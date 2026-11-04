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
    let mut services = std::collections::HashMap::new();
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
        let mut ports = host;
        while let Some(port_start) = ports.find("<port ") {
            let port_tail = &ports[port_start..];
            let Some(port_end) = port_tail.find("</port>") else {
                break;
            };
            let block = &port_tail[..port_end];
            ports = &port_tail[port_end + 7..];
            if xml_attr(block, "protocol").as_deref() != Some("tcp")
                || xml_attr(block, "state").as_deref() != Some("open")
            {
                continue;
            }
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
            services.insert(
                (ip.clone(), port),
                NmapService {
                    name: xml_attr(service, "name").unwrap_or_default(),
                    product: xml_attr(service, "product").unwrap_or_default(),
                    version: xml_attr(service, "version").unwrap_or_default(),
                    extrainfo: xml_attr(service, "extrainfo").unwrap_or_default(),
                    cpe: xml_cpes(service),
                    tunnel: xml_attr(service, "tunnel").unwrap_or_default(),
                    method: xml_attr(service, "method").unwrap_or_default(),
                },
            );
        }
    }
    services
}

/// Label the open ports with `nmap -sV`. Best-effort: a missing nmap, a killed
/// run, or a timeout leaves the ports exactly as the scan found them.
pub(super) fn enrich_services(
    hosts: &mut [jsscan_netvapt::Host],
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    advanced: bool,
) {
    let Some(binary) = engine_binary("nmap") else {
        return;
    };
    let mut targets: Vec<&str> = Vec::new();
    let mut ports = std::collections::BTreeSet::new();
    for host in hosts.iter() {
        let mut open = false;
        for port in &host.ports {
            if port.state == "open" {
                ports.insert(port.port);
                open = true;
            }
        }
        if open {
            targets.push(&host.ip);
        }
    }
    // A version pass is a second full connection round: keep it bounded so a
    // large sweep does not silently double into an unbounded run.
    if targets.is_empty() || ports.is_empty() || targets.len() > 256 || ports.len() > 512 {
        return;
    }
    let port_list = ports
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut command = std::process::Command::new(binary);
    let mut probes = vec![
        "-sT",
        "-Pn",
        "-n",
        "-T4",
        "-sV",
        "--max-retries",
        "1",
        "--host-timeout",
        "45s",
        "-oX",
        "-",
    ];
    // Advanced recon runs the full version probe; the normal pass stays light so a
    // large sweep does not pay for every probe on every open port.
    if !advanced {
        probes.push("--version-light");
    }
    command.args(&probes).arg("-p").arg(&port_list);
    for target in &targets {
        command.arg(target);
    }
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let Ok(mut child) = command.spawn() else {
        return;
    };
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
            text
        })
    });
    let budget = std::time::Duration::from_secs(150);
    let started = std::time::Instant::now();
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
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.wait();
    let output = stdout
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    let services = parse_nmap_services(&output);
    if services.is_empty() {
        return;
    }
    for host in hosts.iter_mut() {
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
}
