//! The VAPT assistant's deterministic first layer.
//!
//! The expensive part of an assistant is context. This module compiles the linked net
//! runs into one compact digest (host -> open services -> risks), runs a local rule set,
//! and caches each hypothesis template by a service/rule fingerprint. A cache hit costs
//! zero tokens; the assistant ledger records the budget even when, as in this layer, no
//! model was called.
//!
//! The LLM is deliberately absent here: the digest and the hypothesis object are the
//! interface an LLM layer will use later. That keeps P0 offline, deterministic and cheap.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use jsscan_core::timeutil::now_rfc3339_nano;
use jsscan_store::engagements::{
    AssistantRun, AuditEvent, CachedHypothesis, Engagement, EngagementCheck, EngagementFinding,
    Hypothesis,
};
use jsscan_store::netvapt::{NetPort, NetRun};
use jsscan_store::Store;
use serde_json::{json, Value};

use crate::knowledge::{self, Row};
use crate::{Request, Response};

const DEFAULT_TOKEN_BUDGET: i64 = 20_000;
const MAX_CONTEXT_HOSTS: usize = 256;

/// One service on one device, merged across every linked run.
#[derive(Debug, Clone, Default)]
pub(crate) struct ServiceEvidence {
    pub(crate) port: i32,
    pub(crate) proto: String,
    pub(crate) state: String,
    pub(crate) service: String,
    pub(crate) product: String,
    pub(crate) version: String,
    pub(crate) extrainfo: String,
    pub(crate) cpe: Vec<String>,
    pub(crate) tunnel: String,
    pub(crate) method: String,
}

/// One device in the compiled context.
#[derive(Debug, Clone, Default)]
struct HostEvidence {
    ip: String,
    names: Vec<String>,
    mac: String,
    vendor: String,
    os: String,
    sources: Vec<String>,
    /// `source:key=value` facts the device published about itself.
    identity: Vec<String>,
    excluded: bool,
    services: BTreeMap<i32, ServiceEvidence>,
}

/// Every open port that no probe could name must produce at least one hypothesis.
/// Specific rules above describe known services; this is the deterministic fallback
/// for the rest (dynamic RPC ports, vendor agents, unknown listeners). An identified
/// port (product, service or probe method populated) never gets this stub — the
/// rule hypotheses are enough, and a stub would dilute the identified signal.
const GENERIC_RULE_ID: &str = "service-exposed";
const GENERIC_CLAIM: &str = "Unidentified service on {ip}:{port} needs validation";
const GENERIC_RATIONALE: &str =
    "The {service} port is reachable ({service_detail}). Nmap safe checks can tell us more: {scripts}.";
const GENERIC_CHECK: &str = "nmap -Pn -p{port} -sV --script \"safe and not broadcast and not external\" --script-timeout 20s {ip}";
const GENERIC_CONNECT_ID: &str = "service-connect";
const GENERIC_CONNECT_RATIONALE: &str =
    "The {service} port is reachable ({service_detail}) on a filtered segment; a direct read-only TCP banner probe is used instead of nmap's script pass.";
const GENERIC_CONNECT_CHECK: &str = "tcp connect {ip}:{port} (read-only banner)";

fn new_id(prefix: &str) -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    let random = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok();
    if !random {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let seed = format!("{nanos}-{}", std::process::id());
        for (index, byte) in seed.bytes().enumerate() {
            bytes[index % 16] ^= byte;
        }
    }
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{prefix}-{hex}")
}

fn fingerprint(port: i32, rule: &str, service: &str, version: &str) -> String {
    let raw = format!(
        "{port}|{rule}|{}|{}",
        service.to_ascii_lowercase(),
        version.to_ascii_lowercase()
    );
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in raw.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn fill(template: &str, host: &HostEvidence, service: &ServiceEvidence) -> String {
    let service_name = if service.service.is_empty() {
        "unknown".to_string()
    } else {
        service.service.clone()
    };
    let scripts = crate::vapt_catalog::safe_scripts_for(&service_name);
    let script_list = if scripts.is_empty() {
        "nmap's safe script set".to_string()
    } else {
        scripts.join(", ")
    };
    let detail = [
        service.product.clone(),
        service.version.clone(),
        service.extrainfo.clone(),
        service.cpe.join(", "),
        service.tunnel.clone(),
        service.method.clone(),
    ]
    .into_iter()
    .filter(|part| !part.trim().is_empty())
    .collect::<Vec<_>>()
    .join(" | ");
    let detail = if detail.is_empty() {
        "no version metadata".to_string()
    } else {
        detail
    };
    template
        .replace("{ip}", &host.ip)
        .replace("{port}", &service.port.to_string())
        .replace("{service}", &service_name)
        .replace("{scripts}", &script_list)
        .replace("{service_detail}", &detail)
}

fn risks(host: &HostEvidence) -> Vec<&'static str> {
    let open: std::collections::HashSet<i32> = host
        .services
        .values()
        .filter(|service| service.state == "open")
        .map(|service| service.port)
        .collect();
    let mut out = Vec::new();
    if open.contains(&445) {
        out.push("SMB");
    }
    if open.contains(&3389) {
        out.push("RDP");
    }
    if open.contains(&5985) || open.contains(&5986) {
        out.push("WinRM");
    }
    if open.contains(&23) {
        out.push("Telnet");
    }
    if open.contains(&21) {
        out.push("FTP");
    }
    if [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]
        .iter()
        .any(|port| open.contains(port))
    {
        out.push("Database");
    }
    if open.contains(&631) || open.contains(&9100) {
        out.push("Printer");
    }
    if [8080, 8443, 9000, 9090, 10000]
        .iter()
        .any(|port| open.contains(port))
    {
        out.push("Admin UI");
    }
    if open.contains(&2049) {
        out.push("NFS");
    }
    if open.contains(&5900) || open.contains(&5901) {
        out.push("VNC");
    }
    if host.names.is_empty() && host.vendor.is_empty() {
        out.push("Unmanaged");
    }
    out
}

fn open_services(host: &HostEvidence) -> impl Iterator<Item = &ServiceEvidence> {
    host.services
        .values()
        .filter(|service| service.state == "open")
}

/// Every name the service answers to: the version probe's label, its first
/// token (nmap often appends the product/version), and the catalog name for
/// the port. Rules are matched against these rather than against port numbers.
fn service_names(service: &ServiceEvidence) -> Vec<String> {
    let mut names = Vec::new();
    let stored = service.service.trim().to_ascii_lowercase();
    if !stored.is_empty() {
        if let Some(first) = stored.split_whitespace().next() {
            names.push(first.to_string());
        }
        names.push(stored.clone());
        if let Some(after_slash) = stored.rsplit('/').next() {
            if !after_slash.is_empty() {
                names.push(after_slash.to_string());
            }
        }
    }
    if let Some(catalog) = crate::vapt_catalog::service_for_port(service.port) {
        names.push(catalog.to_ascii_lowercase());
    }
    names.sort();
    names.dedup();
    names
}

/// The label the local CVE table is matched against: product + version + extra,
/// falling back to the service name when nmap gave no product metadata. Matching
/// only `service` (for example "ssh") can never fire a version lead, because the
/// lead's range parser needs a version token.
fn version_label(service: &ServiceEvidence) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let product = service.product.trim();
    if !product.is_empty() {
        parts.push(product);
    } else if !service.service.trim().is_empty() {
        parts.push(service.service.trim());
    }
    if !service.version.trim().is_empty() {
        parts.push(service.version.trim());
    }
    if !service.extrainfo.trim().is_empty() {
        parts.push(service.extrainfo.trim());
    }
    parts.join(" ")
}

fn rule_matches(rule: &Row, service: &ServiceEvidence, names: &[String]) -> bool {
    knowledge::matches(rule, service, names)
}

fn collect_evidence(store: &Store, engagement: &Engagement) -> Result<Vec<HostEvidence>, String> {
    let runs = store
        .net_runs_for_engagement(&engagement.id)
        .map_err(|error| error.to_string())?;
    let mut by_ip: BTreeMap<String, HostEvidence> = BTreeMap::new();
    for run in runs {
        let hosts = store.net_hosts(&run.id).unwrap_or_default();
        let ports = store.net_ports(&run.id).unwrap_or_default();
        let mut ports_by_ip: HashMap<String, Vec<NetPort>> = HashMap::new();
        for port in ports {
            ports_by_ip.entry(port.ip.clone()).or_default().push(port);
        }
        for host in hosts {
            let entry = by_ip
                .entry(host.ip.clone())
                .or_insert_with(|| HostEvidence {
                    ip: host.ip.clone(),
                    ..Default::default()
                });
            if entry.mac.is_empty() {
                entry.mac = host.mac;
            }
            if entry.vendor.is_empty() {
                entry.vendor = host.vendor;
            }
            if entry.os.is_empty() {
                entry.os = host.os_hint;
            }
            entry.excluded |= host.excluded;
            for name in host.hostnames.split(',').map(str::trim) {
                if !name.is_empty() && !entry.names.iter().any(|known| known == name) {
                    entry.names.push(name.to_string());
                }
            }
            for source in host.sources.split(',').map(str::trim) {
                if !source.is_empty() && !entry.sources.iter().any(|known| known == source) {
                    entry.sources.push(source.to_string());
                }
            }
            for fact in host.identity.split(',').map(str::trim) {
                if fact.is_empty() {
                    continue;
                }
                if !entry.identity.iter().any(|known| known == fact) {
                    entry.identity.push(fact.to_string());
                }
                // A manufacturer the device published is a stronger vendor
                // signal than an OUI prefix; a friendly name is a name.
                if let Some((key, value)) = fact_key_value(fact) {
                    match key {
                        "manufacturer" | "vendor" if entry.vendor.is_empty() => {
                            entry.vendor = value.to_string();
                        }
                        "friendly_name" if entry.names.is_empty() => {
                            entry.names.push(value.to_string());
                        }
                        _ => {}
                    }
                }
            }
            for port in ports_by_ip.get(&host.ip).into_iter().flatten() {
                let service =
                    entry
                        .services
                        .entry(port.port as i32)
                        .or_insert_with(|| ServiceEvidence {
                            port: port.port as i32,
                            ..Default::default()
                        });
                if service.proto.is_empty() {
                    service.proto = if port.proto.is_empty() {
                        "tcp".to_string()
                    } else {
                        port.proto.clone()
                    };
                }
                if service.state.is_empty() {
                    service.state = port.state.clone();
                }
                if service.service.is_empty() && !port.service.is_empty() {
                    service.service = port.service.clone();
                }
                if service.service.is_empty() || service.service == "unknown" {
                    if let Some(name) = crate::vapt_catalog::service_for_port(service.port) {
                        service.service = name;
                    }
                }
                if service.product.is_empty() {
                    service.product = port.product.clone();
                }
                if service.version.is_empty() {
                    service.version = port.version.clone();
                }
                if service.extrainfo.is_empty() {
                    service.extrainfo = port.extrainfo.clone();
                }
                if service.cpe.is_empty() && !port.cpe.is_empty() {
                    service.cpe = port.cpe.split(',').map(str::to_string).collect();
                }
                if service.tunnel.is_empty() {
                    service.tunnel = port.tunnel.clone();
                }
                if service.method.is_empty() {
                    service.method = port.method.clone();
                }
            }
        }
    }
    let mut hosts: Vec<HostEvidence> = by_ip.into_values().collect();
    hosts.truncate(MAX_CONTEXT_HOSTS);
    Ok(hosts)
}

/// `mdns:model=Printer` -> ("model", "Printer"). The source prefix stays in the
/// stored fact but not in the key.
fn fact_key_value(fact: &str) -> Option<(&str, &str)> {
    let (_, rest) = fact.split_once(':')?;
    let (key, value) = rest.split_once('=')?;
    Some((key.trim(), value.trim()))
}

fn open_port(host: &HostEvidence, port: i32) -> bool {
    host.services
        .values()
        .any(|service| service.state == "open" && service.port == port)
}

fn open_any(host: &HostEvidence, ports: &[i32]) -> bool {
    host.services
        .values()
        .any(|service| service.state == "open" && ports.contains(&service.port))
}

fn mentions(haystack: &str, words: &[&str]) -> bool {
    words.iter().any(|word| haystack.contains(word))
}

const NETWORK_VENDORS: &[&str] = &[
    "tp-link", "netgear", "dlink", "ubiquiti", "mikrotik", "linksys",
];

struct DeviceClass {
    kind: &'static str,
    confidence: &'static str,
}

/// Classify from evidence, not from a vendor name. A TP-Link OUI proves the
/// manufacturer, not the role: a mesh node, a USB Wi-Fi adapter and a router
/// share it. When only the vendor supports a role, the answer is the neutral
/// `network device` at low confidence, and the signal list explains why.
fn classify(host: &HostEvidence) -> DeviceClass {
    let names = host.names.join(" ").to_ascii_lowercase();
    let vendor = host.vendor.to_ascii_lowercase();
    let os = host.os.to_ascii_lowercase();
    let facts = format!(
        "{names} {vendor} {os} {}",
        host.identity.join(" ").to_ascii_lowercase()
    );
    let class = |kind, confidence| DeviceClass { kind, confidence };

    let mobile_words = [
        "iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "redmi", "xiaomi", "oppo",
        "vivo", "samsung", "huawei", "phone", "mobile",
    ];
    if open_port(host, 62078) || mentions(&names, &mobile_words) || mentions(&os, &mobile_words) {
        return class("mobile", "high");
    }
    if mentions(&vendor, &mobile_words) {
        return class("mobile", "medium");
    }

    let camera_words = ["camera", "ipcam", "hikvision", "dahua", "axis", "nvr"];
    if mentions(&facts, &camera_words) {
        return class("camera", "high");
    }
    if open_any(host, &[554, 8554]) {
        return class("camera", "medium");
    }

    let printer_words = ["printer", "epson", "canon", "brother", "lexmark", "xerox"];
    if mentions(&facts, &printer_words) {
        return class("printer", "high");
    }
    if open_any(host, &[631, 9100]) {
        return class("printer", "medium");
    }

    let nas_words = [
        "nas",
        "synology",
        "diskstation",
        "qnap",
        "freenas",
        "truenas",
        "unraid",
    ];
    if mentions(&facts, &nas_words) {
        return class("nas", "high");
    }
    if open_any(host, &[445, 139]) && open_any(host, &[5000, 5001, 2049]) {
        return class("nas", "medium");
    }

    let router_words = ["router", "gateway", "openwrt", "fritz"];
    if mentions(&facts, &router_words) {
        return class("router", "high");
    }
    // A DNS server that advertises over SSDP and runs a management plane is a
    // gateway even when it publishes no name.
    if open_port(host, 53)
        && open_any(host, &[80, 443])
        && host.sources.iter().any(|source| source == "ssdp")
    {
        return class("router", "medium");
    }

    // Manufacturer evidence only. A network-gear OUI with a non-Windows OS and a
    // management plane is a network device; 80/443 alone must not promote it to
    // "server". A Windows host with a network-card vendor stays a Windows host.
    if mentions(&vendor, NETWORK_VENDORS) && !mentions(&os, &["windows", "macos", "mac os"]) {
        let confidence = if open_any(host, &[80, 443, 8080, 8443]) || open_port(host, 53) {
            "medium"
        } else {
            "low"
        };
        return class("network device", confidence);
    }

    let iot_words = ["espressif", "tuya", "shelly", "sonoff", "tasmota", "iot"];
    if mentions(&facts, &iot_words) {
        return class("iot", "high");
    }
    if open_port(host, 1883) {
        return class("iot", "medium");
    }

    if mentions(&os, &["windows"]) {
        return class("windows", "high");
    }
    if open_any(host, &[3389, 5985, 5986]) || (open_port(host, 445) && open_port(host, 135)) {
        return class("windows", "medium");
    }

    let open = host
        .services
        .values()
        .filter(|service| service.state == "open")
        .count();
    if open_any(
        host,
        &[25, 110, 143, 993, 995, 3306, 5432, 6379, 9200, 27017],
    ) || (open >= 3 && open_any(host, &[22, 80, 443, 8080, 8443]))
    {
        return class("server", "medium");
    }

    if mentions(
        &facts,
        &["macbook", "imac", "laptop", "desktop", "workstation"],
    ) || mentions(&vendor, &["apple"])
    {
        return class("workstation", "medium");
    }
    if mentions(&os, &["linux", "unix"]) {
        return class("linux", "high");
    }
    if open_port(host, 22) {
        return class("linux", "medium");
    }
    class("unknown", "low")
}

fn device_type(host: &HostEvidence) -> &'static str {
    classify(host).kind
}

fn device_confidence(host: &HostEvidence) -> &'static str {
    classify(host).confidence
}

fn is_virtual_mac(mac: &str) -> bool {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() < 6 {
        return false;
    }
    let prefix = hex[..6].to_ascii_lowercase();
    matches!(
        prefix.as_str(),
        // VMware, VirtualBox, QEMU/KVM, Xen, Hyper-V
        "000569" | "000c29" | "005056" | "080027" | "525400" | "00163e" | "00155d"
    )
}

/// Contradictions that a single device rarely produces but a honeypot or an
/// emulator often does. These are signals for the operator, never a verdict.
fn device_signals(host: &HostEvidence) -> Vec<String> {
    let mut out = Vec::new();
    let open = host
        .services
        .values()
        .filter(|service| service.state == "open")
        .count();
    if open >= 5 && open == host.services.len() {
        out.push("all probed ports open".to_string());
    }
    if !host.mac.is_empty() && is_virtual_mac(&host.mac) {
        out.push("virtual MAC (hypervisor OUI)".to_string());
    }
    if host.names.is_empty() && host.vendor.is_empty() && open >= 3 {
        out.push("no advertised identity".to_string());
    }
    if (open_port(host, 631) || open_port(host, 9100))
        && (open_any(host, &[3389, 5900]) || open_any(host, &[3306, 5432, 6379, 9200, 27017]))
    {
        out.push("mixed roles (printer + remote/database)".to_string());
    }
    if let Some(year) = http_date_year(host) {
        let now = now_rfc3339_nano();
        if let Some(local) = now.get(0..4).and_then(|value| value.parse::<i32>().ok()) {
            if year < local - 1 || year > local + 1 {
                out.push(format!(
                    "clock skew: HTTP Date year {year} vs local {local}"
                ));
            }
        }
    }
    if open_any(host, &[554, 8554]) && open_port(host, 445) {
        out.push("mixed roles (camera + SMB)".to_string());
    }
    out
}

fn signal_weight(signal: &str) -> u32 {
    if signal == "all probed ports open" {
        3
    } else if signal.starts_with("virtual MAC")
        || signal.starts_with("mixed roles")
        || signal.starts_with("MAC shared")
        || signal.starts_with("clock skew")
        || signal.starts_with("banner")
    {
        2
    } else {
        1
    }
}

fn honeypot_score(signals: &[String]) -> u32 {
    signals.iter().map(|signal| signal_weight(signal)).sum()
}

fn possible_honeypot(signals: &[String]) -> bool {
    signals
        .iter()
        .any(|signal| signal == "all probed ports open")
        || honeypot_score(signals) >= 4
}

/// Cross-host contradictions: an emulator farm answers on many addresses with
/// one service fingerprint or one MAC. Ordinary fleets share a vendor, so the
/// fingerprint and the MAC are the useful joins, not the OUI.
const COMMON_PORTS: &[i32] = &[
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 631, 993, 995, 1883, 3389, 5000, 5900, 8080,
    8443, 9100,
];

fn cluster_signals(hosts: &[HostEvidence]) -> HashMap<String, Vec<String>> {
    let mut by_fingerprint: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_mac: HashMap<String, Vec<String>> = HashMap::new();
    for host in hosts {
        let mut numbers: Vec<i32> = open_services(host).map(|service| service.port).collect();
        numbers.sort();
        let mut ports: Vec<String> = open_services(host)
            .map(|service| format!("{}/{}", service.port, service.service.to_ascii_lowercase()))
            .collect();
        ports.sort();
        // A fleet of identical routers or Windows PCs shares the common set; that
        // is normal. Only a shared set containing a non-standard port is worth a
        // signal, because an emulator farm reuses the same odd fingerprint.
        if ports.len() >= 2 && numbers.iter().any(|port| !COMMON_PORTS.contains(port)) {
            by_fingerprint
                .entry(ports.join(","))
                .or_default()
                .push(host.ip.clone());
        }
        if !host.mac.is_empty() {
            by_mac
                .entry(host.mac.to_ascii_lowercase())
                .or_default()
                .push(host.ip.clone());
        }
    }
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for ips in by_fingerprint.values() {
        if ips.len() >= 3 {
            for ip in ips {
                out.entry(ip.clone())
                    .or_default()
                    .push(format!("service fingerprint shared by {} hosts", ips.len()));
            }
        }
    }
    for ips in by_mac.values() {
        if ips.len() >= 2 {
            for ip in ips {
                out.entry(ip.clone())
                    .or_default()
                    .push(format!("MAC shared by {} addresses", ips.len()));
            }
        }
    }
    out
}

/// Cohorts are the fleet the scan can see: hosts that agree on their observed
/// features. A member carrying a port the rest do not, or lacking one most of
/// them share, is an outlier. No vendor or port pair is special-cased; the
/// cohort exists only when at least three active hosts agree.
#[derive(Clone, Default)]
struct CohortView {
    id: String,
    members: Vec<String>,
    shared: Vec<String>,
    outliers: Vec<String>,
}

#[derive(Default)]
struct CohortReport {
    by_ip: HashMap<String, CohortView>,
    signals: HashMap<String, Vec<String>>,
}

#[derive(Default, Clone)]
struct Features {
    ports: BTreeSet<String>,
    services: BTreeSet<String>,
    identity: BTreeSet<String>,
}

/// Whether a service row carries a positive identification: a probed service
/// name, a product string, or the method that produced it. `unknown` is the
/// stored form of "nothing named this port", so it does not count. An identified
/// port never needs the `GENERIC_RULE_ID` stub, and it counts toward coverage as
/// "identified".
fn service_identified(service: &ServiceEvidence) -> bool {
    let name = service.service.trim();
    let named = !name.is_empty() && !name.eq_ignore_ascii_case("unknown");
    !service.product.trim().is_empty() || named || service.method == "banner"
}

fn features(host: &HostEvidence) -> Features {
    let mut features = Features::default();
    for service in open_services(host) {
        let label = service
            .service
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let port = if label.is_empty() {
            service.port.to_string()
        } else {
            format!("{}/{}", service.port, label)
        };
        features.ports.insert(port);
        if !label.is_empty() {
            features.services.insert(label);
        }
        let product = service.product.trim().to_ascii_lowercase();
        if !product.is_empty() {
            features.services.insert(format!("product:{product}"));
        }
    }
    if !host.vendor.trim().is_empty() {
        features.identity.insert(format!(
            "vendor:{}",
            host.vendor.trim().to_ascii_lowercase()
        ));
    }
    if !host.os.trim().is_empty() {
        features
            .identity
            .insert(format!("os:{}", host.os.trim().to_ascii_lowercase()));
    }
    for fact in &host.identity {
        let Some((key, value)) = fact_key_value(fact) else {
            continue;
        };
        if matches!(
            key,
            "manufacturer" | "model" | "model_number" | "device_type" | "server"
        ) {
            features
                .identity
                .insert(format!("{key}:{}", value.to_ascii_lowercase()));
        }
    }
    features
}

fn jaccard(left: &BTreeSet<String>, right: &BTreeSet<String>) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 0.0;
    }
    let shared = left.intersection(right).count() as f64;
    let union = left.union(right).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        shared / union
    }
}

fn similarity(left: &Features, right: &Features) -> f64 {
    let shared_ports = left.ports.intersection(&right.ports).count();
    let shared_identity = left.identity.intersection(&right.identity).count();
    if shared_ports < 2 && shared_identity == 0 {
        return 0.0;
    }
    let mut score =
        0.5 * jaccard(&left.ports, &right.ports) + 0.3 * jaccard(&left.services, &right.services);
    let mut weight = 0.8;
    if !left.identity.is_empty() || !right.identity.is_empty() {
        score += 0.2 * jaccard(&left.identity, &right.identity);
        weight += 0.2;
    }
    score / weight
}

fn find(parent: &mut [usize], index: usize) -> usize {
    if parent[index] != index {
        parent[index] = find(parent, parent[index]);
    }
    parent[index]
}

fn shared_ports(members: &[usize], vectors: &[Features]) -> BTreeSet<String> {
    let Some(first) = members.first() else {
        return BTreeSet::new();
    };
    let mut shared = vectors[*first].ports.clone();
    for index in members.iter().skip(1) {
        shared.retain(|port| vectors[*index].ports.contains(port));
    }
    shared
}

fn shared_identity(members: &[usize], vectors: &[Features]) -> BTreeSet<String> {
    let Some(first) = members.first() else {
        return BTreeSet::new();
    };
    let mut shared = vectors[*first].identity.clone();
    for index in members.iter().skip(1) {
        shared.retain(|fact| vectors[*index].identity.contains(fact));
    }
    shared
}

fn majority_ports(members: &[usize], vectors: &[Features]) -> BTreeSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for index in members {
        for port in &vectors[*index].ports {
            *counts.entry(port.clone()).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .filter(|(_, count)| count * 3 >= members.len() * 2)
        .map(|(port, _)| port)
        .collect()
}

fn cohort_analysis(hosts: &[HostEvidence]) -> CohortReport {
    let vectors: Vec<Features> = hosts.iter().map(features).collect();
    let active: Vec<usize> = (0..hosts.len())
        .filter(|index| !hosts[*index].excluded)
        .collect();
    let mut parent: Vec<usize> = (0..active.len()).collect();
    for left in 0..active.len() {
        for right in left + 1..active.len() {
            if similarity(&vectors[active[left]], &vectors[active[right]]) >= 0.6 {
                let left_root = find(&mut parent, left);
                let right_root = find(&mut parent, right);
                if left_root != right_root {
                    parent[right_root] = left_root;
                }
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (position, index) in active.iter().enumerate() {
        let root = find(&mut parent, position);
        groups.entry(root).or_default().push(*index);
    }

    let mut report = CohortReport::default();
    let mut number = 0;
    for members in groups.into_values() {
        if members.len() < 3 {
            continue;
        }
        number += 1;
        let ips: Vec<String> = members
            .iter()
            .map(|index| hosts[*index].ip.clone())
            .collect();
        let id = format!("cohort-{number}-{}", ips[0].replace('.', "-"));
        let ports = shared_ports(&members, &vectors);
        let identity = shared_identity(&members, &vectors);
        let majority = majority_ports(&members, &vectors);
        let mut shared: Vec<String> = ports.iter().cloned().collect();
        shared.extend(identity.iter().cloned());
        shared.sort();
        shared.truncate(8);

        for (position, index) in members.iter().enumerate() {
            let mut rare: Vec<&String> = vectors[*index]
                .ports
                .iter()
                .filter(|port| {
                    let count = members
                        .iter()
                        .filter(|other| vectors[**other].ports.contains(*port))
                        .count();
                    count * 3 <= members.len()
                })
                .collect();
            rare.sort();
            let mut outliers: Vec<String> = rare
                .first()
                .map(|port| vec![format!("has {port} (rare in cohort)")])
                .unwrap_or_default();
            if outliers.is_empty() {
                let mut missing: Vec<&String> = majority
                    .iter()
                    .filter(|port| !vectors[*index].ports.contains(*port))
                    .collect();
                missing.sort();
                if let Some(port) = missing.first() {
                    outliers.push(format!("lacks {port} shared by the cohort"));
                }
            }
            let view = CohortView {
                id: id.clone(),
                members: ips.clone(),
                shared: shared.clone(),
                outliers: outliers.clone(),
            };
            report.by_ip.insert(ips[position].clone(), view);
            if let Some(outlier) = outliers.first() {
                report
                    .signals
                    .entry(ips[position].clone())
                    .or_default()
                    .push(format!("cohort outlier: {outlier}"));
            }
        }
    }
    report
}

/// The year a service published in its HTTP Date header, if any. A stale year
/// is an inconsistency signal, not a verdict.
fn http_date_year(host: &HostEvidence) -> Option<i32> {
    for service in open_services(host) {
        let detail = service.extrainfo.as_str();
        let Some(index) = detail.find("date: ") else {
            continue;
        };
        for token in detail[index + 6..].split_whitespace() {
            let digits = token.trim_matches(|character: char| !character.is_ascii_digit());
            if digits.len() == 4 {
                if let Ok(year) = digits.parse::<i32>() {
                    return Some(year);
                }
            }
        }
    }
    None
}

/// Filtered ports are the evidence for a firewall guess. `filtered` means no
/// response at all; `partially-filtered` means some services answered while
/// others were silently dropped. This is the signal the adaptive probe step
/// will use, not an active firewall test.
fn firewall_state(host: &HostEvidence) -> (&'static str, usize) {
    let mut filtered = 0usize;
    let mut open = 0usize;
    for service in host.services.values() {
        match service.state.as_str() {
            "filtered" => filtered += 1,
            "open" => open += 1,
            _ => {}
        }
    }
    if filtered == 0 {
        ("", 0)
    } else if open == 0 {
        ("filtered", filtered)
    } else {
        ("partially-filtered", filtered)
    }
}

fn host_view(host: &HostEvidence) -> Value {
    let (firewall, filtered_ports) = firewall_state(host);
    let signals = device_signals(host);
    let honeypot = possible_honeypot(&signals);
    json!({
        "ip": host.ip,
        "names": host.names,
        "mac": host.mac,
        "vendor": host.vendor,
        "os": host.os,
        "identity": host.identity,
        "device_type": device_type(host),
        "device_confidence": device_confidence(host),
        "signals": signals,
        "honeypot_score": honeypot_score(&signals),
        "possible_honeypot": honeypot,
        "firewall": firewall,
        "filtered_ports": filtered_ports,
        "sources": host.sources,
        "excluded": host.excluded,
        "risks": risks(host),
        "services": open_services(host)
            .map(|service| json!({
                "port": service.port,
                "proto": if service.proto.is_empty() {
                    "tcp".to_string()
                } else {
                    service.proto.clone()
                },
                "service": service.service,
                "product": service.product,
                "version": service.version,
                "extrainfo": service.extrainfo,
                "cpe": service.cpe,
                "tunnel": service.tunnel,
                "method": service.method,
            }))
            .collect::<Vec<Value>>(),
    })
}

fn build_digest(
    engagement: &Engagement,
    runs: &[jsscan_store::netvapt::NetRun],
    hosts: &[HostEvidence],
) -> (Value, i64) {
    let mut digest = json!({
        "engagement": {
            "id": engagement.id,
            "name": engagement.name,
            "cidr": engagement.cidr,
            "iface": engagement.iface,
            "authorization": engagement.authorization,
        },
        "runs": runs.iter().map(|run| json!({
            "id": run.id,
            "cidr": run.cidr,
            "engine": run.engine,
            "profile": run.profile,
            "status": run.status,
            "created_at": run.created_at,
        })).collect::<Vec<Value>>(),
        "hosts": hosts.iter().map(host_view).collect::<Vec<Value>>(),
    });
    let tokens = serde_json::to_string(&digest)
        .unwrap_or_default()
        .len()
        .div_ceil(4) as i64;
    digest["context_tokens"] = json!(tokens);
    (digest, tokens)
}

fn engagement_view(engagement: &Engagement) -> Value {
    let spend = engagement.input_tokens + engagement.output_tokens;
    let scope = crate::vapt_scope::load_scope(&engagement.scope_json);
    json!({
        "id": engagement.id,
        "name": engagement.name,
        "cidr": engagement.cidr,
        "iface": engagement.iface,
        "authorization": engagement.authorization,
        "scope": {
            "cidrs": scope.cidrs,
            "hosts": scope.hosts,
            "excluded": scope.excluded,
            "defaulted": engagement.scope_json.trim().is_empty(),
        },
        "token_budget": engagement.token_budget,
        "tokens_used": spend,
        "input_tokens": engagement.input_tokens,
        "output_tokens": engagement.output_tokens,
        "context_tokens": engagement.context_tokens,
        "assistant_calls": engagement.assistant_calls,
        "cache_hits": engagement.cache_hits,
        "status": engagement.status,
        "created_at": engagement.created_at,
        "hypothesis_count": engagement.hypothesis_count,
        "finding_count": engagement.finding_count,
    })
}

/// A safe, unchecked hypothesis is worth running when it is uncertain, severe,
/// and about a feature the cohort does not share. Operator labels on the same
/// fingerprint adjust the ranking: a confirmation elsewhere is evidence for the
/// rule; a dismissal is evidence against it. The score is a ranking, not a
/// confidence claim; the reason travels with it so the operator can disagree.
fn probe_score(
    confidence: &str,
    severity: &str,
    outlier: bool,
    retry: bool,
    confirmed: i32,
    dismissed: i32,
) -> i32 {
    let confidence = match confidence {
        "low" => 3,
        "medium" => 2,
        "high" => 1,
        _ => 1,
    };
    let severity = match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    };
    let mut score = confidence + severity;
    if outlier {
        score += 2;
    }
    if retry {
        score += 1;
    }
    score += confirmed.min(2);
    score -= dismissed.min(2);
    score.max(0)
}

fn select_next_probe(hypotheses: &[Hypothesis], cohorts: &CohortReport) -> Option<Value> {
    let mut outcomes: HashMap<&str, (i32, i32)> = HashMap::new();
    for hypothesis in hypotheses {
        let entry = outcomes.entry(hypothesis.fingerprint.as_str()).or_default();
        match hypothesis.status.as_str() {
            "confirmed" => entry.0 += 1,
            "dismissed" => entry.1 += 1,
            _ => {}
        }
    }
    let mut candidates: Vec<(i32, &Hypothesis, bool, i32, i32)> = Vec::new();
    for hypothesis in hypotheses {
        if matches!(hypothesis.status.as_str(), "confirmed" | "dismissed")
            || hypothesis.check_status != "none"
            || hypothesis.check_class != "safe"
            || hypothesis.check_id.is_empty()
        {
            continue;
        }
        let outlier = cohorts.by_ip.get(&hypothesis.host).is_some_and(|cohort| {
            cohort
                .outliers
                .iter()
                .any(|value| value.contains(&format!("{}/", hypothesis.port)))
        });
        let (confirmed, dismissed) = outcomes
            .get(hypothesis.fingerprint.as_str())
            .copied()
            .unwrap_or_default();
        let score = probe_score(
            &hypothesis.confidence,
            &hypothesis.severity,
            outlier,
            false,
            confirmed,
            dismissed,
        );
        candidates.push((score, hypothesis, outlier, confirmed, dismissed));
    }
    candidates.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.host.cmp(&right.1.host))
            .then_with(|| left.1.port.cmp(&right.1.port))
    });
    let (score, hypothesis, outlier, confirmed, dismissed) = candidates.first().copied()?;
    let mut reason = vec![
        format!("{} severity", hypothesis.severity),
        format!("{} confidence", hypothesis.confidence),
        "safe check pending".to_string(),
    ];
    if outlier {
        reason.push("rare port in cohort".to_string());
    }
    if confirmed > 0 {
        reason.push(format!("confirmed on {confirmed} host(s)"));
    }
    if dismissed > 0 {
        reason.push(format!("dismissed on {dismissed} host(s)"));
    }
    Some(json!({
        "id": hypothesis.id,
        "host": hypothesis.host,
        "port": hypothesis.port,
        "service": hypothesis.service,
        "claim": hypothesis.claim,
        "check_action": hypothesis.check_action,
        "check_class": hypothesis.check_class,
        "score": score,
        "reason": reason.join(" · "),
    }))
}

const GRAPH_BUDGET: usize = 25;

/// The loop stops for one of three honest reasons: the operator asked, there is
/// no edge left that can change the answer, or the budget is smaller than the
/// work still runnable. An empty string means the loop can continue.
fn graph_stop_reason(runnable: usize, terminal: usize, operator_stop: bool) -> String {
    if operator_stop {
        return "operator stopped".to_string();
    }
    if runnable == 0 {
        return if terminal > 0 {
            "no edge can change the answer".to_string()
        } else {
            "no runnable edge".to_string()
        };
    }
    if runnable > GRAPH_BUDGET {
        return format!("budget: {runnable} runnable edges, {GRAPH_BUDGET} allowed");
    }
    String::new()
}

/// Facts are nodes (hosts, services, cohorts, published identity, claims);
/// hypotheses are the test edges. The graph is a plan, not an executor: the
/// existing queue still runs a check only when the operator asks.
fn graph_view(
    hosts: &[HostEvidence],
    hypotheses: &[Hypothesis],
    cohorts: &CohortReport,
    operator_stop: bool,
) -> Value {
    let mut facts: BTreeSet<String> = BTreeSet::new();
    for host in hosts {
        facts.insert(format!("host:{}", host.ip));
        for service in open_services(host) {
            facts.insert(format!("service:{}:{}", host.ip, service.port));
        }
        if let Some(cohort) = cohorts.by_ip.get(&host.ip) {
            facts.insert(format!("cohort:{}", cohort.id));
        }
        for fact in host.identity.iter().take(16) {
            facts.insert(format!("identity:{}:{}", host.ip, fact));
        }
    }
    let mut terminal = 0usize;
    let mut runnable = 0usize;
    for hypothesis in hypotheses {
        facts.insert(format!("claim:{}", hypothesis.id));
        let terminal_edge = matches!(hypothesis.status.as_str(), "confirmed" | "dismissed")
            || matches!(
                hypothesis.check_status.as_str(),
                "confirmed" | "dismissed" | "error"
            );
        if terminal_edge {
            terminal += 1;
        }
        if !terminal_edge
            && hypothesis.check_status == "none"
            && hypothesis.check_class == "safe"
            && !hypothesis.check_id.is_empty()
        {
            runnable += 1;
        }
    }
    let next = select_next_probe(hypotheses, cohorts);
    let stop_reason = graph_stop_reason(runnable, terminal, operator_stop);
    json!({
        "facts": facts.len(),
        "tests": hypotheses.len(),
        "terminal": terminal,
        "runnable": runnable,
        "budget": GRAPH_BUDGET,
        "stop_reason": stop_reason,
        "next": next,
    })
}

/// A hypothesis dies before testing when the evidence that produced it is gone:
/// the host disappeared, the port closed, or a version lead no longer matches
/// the observed product/version. This is the false-positive gate.
fn false_positive_reason(hypothesis: &Hypothesis, hosts: &[HostEvidence]) -> Option<String> {
    let Some(host) = hosts.iter().find(|host| host.ip == hypothesis.host) else {
        return Some("the host is no longer in the engagement evidence".to_string());
    };
    if hypothesis.port > 0
        && matches!(
            hypothesis.check_id.as_str(),
            "deep-service"
                | "deep-vuln"
                | "udp-service"
                | "udp-vuln"
                | "unidentified-probe"
                | "http-headers"
                | "ntp-info"
                | "snmp-info"
                | "dynamic-service"
        )
    {
        return None;
    }
    if hypothesis.port > 0 {
        let Some(service) = host.services.get(&(hypothesis.port as i32)) else {
            return Some("the port is no longer in the engagement evidence".to_string());
        };
        if service.state != "open" {
            return Some(format!("port {} is {}", hypothesis.port, service.state));
        }
        if hypothesis.check_class == "version" {
            let label = version_label(service);
            return match knowledge::match_lead(&label) {
                Some(lead) if lead.claim == hypothesis.claim => None,
                _ => Some("no matching product/version evidence for this lead".to_string()),
            };
        }
    }
    None
}

#[derive(Default, Clone)]
struct PortCoverage {
    service: String,
    identified: usize,
    safe: usize,
    safe_ran: usize,
    confirmed: usize,
    negative: usize,
    opaque: usize,
    manual: usize,
    version: usize,
    state_changing: usize,
}

/// One row per open service, so the dashboard can show that every port had a
/// safe check and what the anonymous evidence actually proved.
fn port_coverage(hosts: &[HostEvidence], hypotheses: &[Hypothesis]) -> Vec<Value> {
    let mut coverage: BTreeMap<(String, i32, String), PortCoverage> = BTreeMap::new();
    for host in hosts {
        for service in open_services(host) {
            let identified = usize::from(service_identified(service));
            let proto = if service.proto.is_empty() {
                "tcp".to_string()
            } else {
                service.proto.clone()
            };
            coverage
                .entry((host.ip.clone(), service.port, proto))
                .or_insert_with(|| PortCoverage {
                    service: service.service.clone(),
                    identified,
                    ..PortCoverage::default()
                });
        }
    }
    for hypothesis in hypotheses {
        if hypothesis.port <= 0 || hypothesis.status == "dismissed" {
            continue;
        }
        let proto = if hypothesis.proto.is_empty() {
            "tcp".to_string()
        } else {
            hypothesis.proto.clone()
        };
        let entry = coverage
            .entry((
                hypothesis.host.clone(),
                hypothesis.port as i32,
                proto.clone(),
            ))
            .or_insert_with(|| PortCoverage {
                service: hypothesis.service.clone(),
                ..PortCoverage::default()
            });
        if (entry.service.is_empty() || entry.service.ends_with("/unknown"))
            && !hypothesis.service.is_empty()
            && !hypothesis.service.ends_with("/unknown")
        {
            entry.service = hypothesis.service.clone();
        }
        match hypothesis.check_class.as_str() {
            "safe" => {
                entry.safe += 1;
                if hypothesis.check_status == "done" {
                    entry.safe_ran += 1;
                    if let Ok(result) = serde_json::from_str::<Value>(&hypothesis.check_result) {
                        match result["verdict"].as_str().unwrap_or("") {
                            "confirmed" => entry.confirmed += 1,
                            "negative" => entry.negative += 1,
                            "inconclusive" => entry.opaque += 1,
                            _ => {}
                        }
                    }
                }
            }
            "version" => entry.version += 1,
            "state_changing" => entry.state_changing += 1,
            _ => entry.manual += 1,
        }
    }
    coverage
        .into_iter()
        .map(|((ip, port, proto), row)| {
            let status = if row.confirmed > 0 {
                "confirmed"
            } else if row.safe_ran > 0 && row.opaque > 0 && row.negative == 0 {
                "opaque"
            } else if row.safe_ran > 0 {
                "tested"
            } else {
                "untested"
            };
            json!({
                "ip": ip,
                "port": port,
                "proto": proto,
                "service": row.service,
                "identified": row.identified,
                "safe": row.safe,
                "safe_ran": row.safe_ran,
                "confirmed": row.confirmed,
                "negative": row.negative,
                "opaque": row.opaque,
                "manual": row.manual,
                "version": row.version,
                "state_changing": row.state_changing,
                "status": status,
            })
        })
        .collect()
}

fn hypothesis_view(hypothesis: &Hypothesis) -> Value {
    json!({
        "id": hypothesis.id,
        "host": hypothesis.host,
        "claim": hypothesis.claim,
        "rationale": hypothesis.rationale,
        "confidence": hypothesis.confidence,
        "severity": hypothesis.severity,
        "status": hypothesis.status,
        "fingerprint": hypothesis.fingerprint,
        "check_action": hypothesis.check_action,
        "created_at": hypothesis.created_at,
        "updated_at": hypothesis.updated_at,
        "port": hypothesis.port,
        "proto": hypothesis.proto,
        "service": hypothesis.service,
        "check_id": hypothesis.check_id,
        "check_class": hypothesis.check_class,
        "check_status": hypothesis.check_status,
        "check_result": hypothesis.check_result,
    })
}

/// Run the deterministic assistant over the engagement's linked evidence. Returns
/// `(created, cache_hits, context_tokens)`.
fn analyze_engagement(
    store: &Store,
    engagement: &Engagement,
    only_hosts: &std::collections::HashSet<String>,
) -> Result<(usize, i64, i64), String> {
    let mut hosts = collect_evidence(store, engagement)?;
    if !only_hosts.is_empty() {
        hosts.retain(|host| only_hosts.contains(&host.ip));
    }
    let runs = store
        .net_runs_for_engagement(&engagement.id)
        .map_err(|error| error.to_string())?;
    let (_digest, context_tokens) = build_digest(engagement, &runs, &hosts);

    let mut cache_hits = 0i64;
    let mut created = 0usize;
    let catalog = crate::knowledge::load();
    let approaches = &catalog.rows;

    for host in &hosts {
        if host.excluded {
            continue;
        }
        let (firewall, _) = firewall_state(host);
        let filtered_segment = !firewall.is_empty();
        let generic_id = if filtered_segment {
            GENERIC_CONNECT_ID
        } else {
            GENERIC_RULE_ID
        };
        let generic_check = if filtered_segment {
            GENERIC_CONNECT_CHECK
        } else {
            GENERIC_CHECK
        };
        let generic_rationale = if filtered_segment {
            GENERIC_CONNECT_RATIONALE
        } else {
            GENERIC_RATIONALE
        };
        for service in open_services(host) {
            let names = service_names(service);
            let port_has_safe = approaches.iter().any(|rule| {
                rule.ports.contains(&service.port) && crate::knowledge::check_class(rule) == "safe"
            });
            for rule in approaches {
                if !rule_matches(rule, service, &names) {
                    continue;
                }
                let check_class = crate::knowledge::check_class(rule);
                let fp = fingerprint(service.port, &rule.id, &service.service, &service.version);
                let template = match store.cached_hypothesis(&fp).map_err(|e| e.to_string())? {
                    Some(cached) => {
                        store
                            .bump_cached_hypothesis(&fp)
                            .map_err(|e| e.to_string())?;
                        cache_hits += 1;
                        cached
                    }
                    None => {
                        let cached = CachedHypothesis {
                            fingerprint: fp.clone(),
                            claim: rule.claim.to_string(),
                            rationale: rule.rationale.to_string(),
                            confidence: rule.confidence.to_string(),
                            severity: rule.severity.to_string(),
                            check_action: rule.check.to_string(),
                            check_id: if rule.interpreter.is_empty() {
                                rule.legacy_id.clone()
                            } else {
                                rule.interpreter.clone()
                            },
                            check_class: check_class.to_string(),
                            hits: 0,
                            created_at: now_rfc3339_nano(),
                        };
                        store
                            .add_cached_hypothesis(&cached)
                            .map_err(|e| e.to_string())?;
                        cached
                    }
                };
                let stamp = now_rfc3339_nano();
                let check_action = fill(&template.check_action, host, service);
                let hypothesis = Hypothesis {
                    id: new_id("hyp"),
                    engagement_id: engagement.id.clone(),
                    host: host.ip.clone(),
                    claim: fill(&template.claim, host, service),
                    rationale: fill(&template.rationale, host, service),
                    confidence: template.confidence,
                    severity: template.severity,
                    status: "proposed".to_string(),
                    fingerprint: fp.clone(),
                    check_action: check_action.clone(),
                    created_at: stamp.clone(),
                    updated_at: stamp,
                    port: service.port as i64,
                    proto: "tcp".to_string(),
                    service: service.service.clone(),
                    check_id: if rule.interpreter.is_empty() {
                        rule.legacy_id.clone()
                    } else {
                        rule.interpreter.clone()
                    },
                    check_class: check_class.to_string(),
                    check_status: "none".to_string(),
                    check_result: String::new(),
                };
                store
                    .refresh_hypothesis_meta(
                        &engagement.id,
                        &host.ip,
                        &fp,
                        service.port as i64,
                        "tcp",
                        &service.service,
                        if rule.interpreter.is_empty() {
                            &rule.legacy_id
                        } else {
                            &rule.interpreter
                        },
                        check_class,
                        &check_action,
                    )
                    .map_err(|e| e.to_string())?;
                if store
                    .add_hypothesis(&hypothesis)
                    .map_err(|e| e.to_string())?
                {
                    created += 1;
                }
            }
            if !port_has_safe && !service_identified(service) {
                let fp = fingerprint(service.port, generic_id, &service.service, "");
                let template = match store.cached_hypothesis(&fp).map_err(|e| e.to_string())? {
                    Some(cached) => {
                        store
                            .bump_cached_hypothesis(&fp)
                            .map_err(|e| e.to_string())?;
                        cache_hits += 1;
                        cached
                    }
                    None => {
                        let cached = CachedHypothesis {
                            fingerprint: fp.clone(),
                            claim: GENERIC_CLAIM.to_string(),
                            rationale: generic_rationale.to_string(),
                            confidence: "medium".to_string(),
                            severity: "low".to_string(),
                            check_action: generic_check.to_string(),
                            check_id: generic_id.to_string(),
                            check_class: "safe".to_string(),
                            hits: 0,
                            created_at: now_rfc3339_nano(),
                        };
                        store
                            .add_cached_hypothesis(&cached)
                            .map_err(|e| e.to_string())?;
                        cached
                    }
                };
                let stamp = now_rfc3339_nano();
                let check_action = fill(&template.check_action, host, service);
                let hypothesis = Hypothesis {
                    id: new_id("hyp"),
                    engagement_id: engagement.id.clone(),
                    host: host.ip.clone(),
                    claim: fill(&template.claim, host, service),
                    rationale: fill(&template.rationale, host, service),
                    confidence: template.confidence,
                    severity: template.severity,
                    status: "proposed".to_string(),
                    fingerprint: fp.clone(),
                    check_action: check_action.clone(),
                    created_at: stamp.clone(),
                    updated_at: stamp,
                    port: service.port as i64,
                    proto: "tcp".to_string(),
                    service: service.service.clone(),
                    check_id: generic_id.to_string(),
                    check_class: "safe".to_string(),
                    check_status: "none".to_string(),
                    check_result: String::new(),
                };
                store
                    .refresh_hypothesis_meta(
                        &engagement.id,
                        &host.ip,
                        &fp,
                        service.port as i64,
                        "tcp",
                        &service.service,
                        generic_id,
                        "safe",
                        &check_action,
                    )
                    .map_err(|e| e.to_string())?;
                let inserted = store
                    .add_hypothesis(&hypothesis)
                    .map_err(|e| e.to_string())?;
                if inserted {
                    created += 1;
                }
            }
            // Version -> CVE lead. Deterministic local intelligence; this is a lead,
            // not a confirmed finding, and no active check is registered for it.
            if let Some(lead) = knowledge::match_lead(&version_label(service)) {
                let fp = fingerprint(service.port, &lead.id, &service.service, &service.version);
                let template = match store.cached_hypothesis(&fp).map_err(|e| e.to_string())? {
                    Some(cached) => {
                        store
                            .bump_cached_hypothesis(&fp)
                            .map_err(|e| e.to_string())?;
                        cache_hits += 1;
                        cached
                    }
                    None => {
                        let cached = CachedHypothesis {
                            fingerprint: fp.clone(),
                            claim: lead.claim.clone(),
                            rationale: format!(
                                "Affected range: {}. CPE: {}. {} Mitigation: {}. Reference: {}",
                                lead.affected, lead.cpe, lead.exploit, lead.remediation, lead.source_url
                            ),
                            confidence: lead.confidence.clone(),
                            severity: lead.severity.clone(),
                            check_action: "Confirm the installed build and patch level, then check whether the vulnerable code path is reachable from this segment. This is a lead, not a confirmed finding.".to_string(),
                            check_id: String::new(),
                            check_class: "version".to_string(),
                            hits: 0,
                            created_at: now_rfc3339_nano(),
                        };
                        store
                            .add_cached_hypothesis(&cached)
                            .map_err(|e| e.to_string())?;
                        cached
                    }
                };
                let stamp = now_rfc3339_nano();
                let hypothesis = Hypothesis {
                    id: new_id("hyp"),
                    engagement_id: engagement.id.clone(),
                    host: host.ip.clone(),
                    claim: template.claim.clone(),
                    rationale: template.rationale.clone(),
                    confidence: template.confidence,
                    severity: template.severity,
                    status: "proposed".to_string(),
                    fingerprint: fp.clone(),
                    check_action: template.check_action.clone(),
                    created_at: stamp.clone(),
                    updated_at: stamp,
                    port: service.port as i64,
                    proto: "tcp".to_string(),
                    service: service.service.clone(),
                    check_id: String::new(),
                    check_class: "version".to_string(),
                    check_status: "none".to_string(),
                    check_result: String::new(),
                };
                store
                    .refresh_hypothesis_meta(
                        &engagement.id,
                        &host.ip,
                        &fp,
                        service.port as i64,
                        "tcp",
                        &service.service,
                        "",
                        "version",
                        &template.check_action,
                    )
                    .map_err(|e| e.to_string())?;
                if store
                    .add_hypothesis(&hypothesis)
                    .map_err(|e| e.to_string())?
                {
                    created += 1;
                }
            }
        }
        // A device with no published name or vendor is a scope/ownership question before
        // it is a technical one.
        if host.names.is_empty() && host.vendor.is_empty() {
            let fp = fingerprint(0, "unmanaged", "", "");
            let template = match store.cached_hypothesis(&fp).map_err(|e| e.to_string())? {
                Some(cached) => {
                    store
                        .bump_cached_hypothesis(&fp)
                        .map_err(|e| e.to_string())?;
                    cache_hits += 1;
                    cached
                }
                None => {
                    let cached = CachedHypothesis {
                        fingerprint: fp.clone(),
                        claim: "Unmanaged device needs ownership confirmation on {ip}".to_string(),
                        rationale: "The device has no hostname or vendor. Confirm it is in scope before testing.".to_string(),
                        confidence: "high".to_string(),
                        severity: "info".to_string(),
                        check_action: "Manual review of the device inventory".to_string(),
                        check_id: String::new(),
                        check_class: "none".to_string(),
                        hits: 0,
                        created_at: now_rfc3339_nano(),
                    };
                    store
                        .add_cached_hypothesis(&cached)
                        .map_err(|e| e.to_string())?;
                    cached
                }
            };
            let stamp = now_rfc3339_nano();
            let placeholder = ServiceEvidence {
                port: 0,
                ..Default::default()
            };
            let hypothesis = Hypothesis {
                id: new_id("hyp"),
                engagement_id: engagement.id.clone(),
                host: host.ip.clone(),
                claim: fill(&template.claim, host, &placeholder),
                rationale: fill(&template.rationale, host, &placeholder),
                confidence: template.confidence,
                severity: template.severity,
                status: "proposed".to_string(),
                fingerprint: fp.clone(),
                check_action: template.check_action.clone(),
                created_at: stamp.clone(),
                updated_at: stamp,
                port: 0,
                proto: "host".to_string(),
                service: String::new(),
                check_id: String::new(),
                check_class: "none".to_string(),
                check_status: "none".to_string(),
                check_result: String::new(),
            };
            store
                .refresh_hypothesis_meta(
                    &engagement.id,
                    &host.ip,
                    &fp,
                    0,
                    "host",
                    "",
                    "",
                    "none",
                    &template.check_action,
                )
                .map_err(|e| e.to_string())?;
            if store
                .add_hypothesis(&hypothesis)
                .map_err(|e| e.to_string())?
            {
                created += 1;
            }
        }
    }

    store
        .add_assistant_run(&AssistantRun {
            id: new_id("arun"),
            engagement_id: engagement.id.clone(),
            model: "rules".to_string(),
            input_tokens: 0,
            output_tokens: 0,
            cache_hits,
            escalations: 0,
            note: format!(
                "deterministic context compiler; {context_tokens} context tokens compiled locally, no model call"
            ),
            purpose: "analyze".to_string(),
            context_tokens,
            created_at: now_rfc3339_nano(),
        })
        .map_err(|error| error.to_string())?;
    prune_stale_generics(store, engagement, &hosts, only_hosts)?;
    store
        .add_engagement_usage(&engagement.id, 0, cache_hits)
        .map_err(|error| error.to_string())?;
    Ok((created, cache_hits, context_tokens))
}

/// Retire a generic hypothesis when a newer run gives the port a different
/// service name, or when a specific approach now covers that host:port.
/// Only untouched proposals are removed, never checked/finding-backed rows.
fn prune_stale_generics(
    store: &Store,
    engagement: &Engagement,
    hosts: &[HostEvidence],
    only_hosts: &std::collections::HashSet<String>,
) -> Result<(), String> {
    let hypotheses = store
        .hypotheses(&engagement.id)
        .map_err(|error| error.to_string())?;
    let mut current: HashMap<(String, i32), Vec<String>> = HashMap::new();
    for host in hosts {
        for service in open_services(host) {
            let names = service_names(service);
            let entry = current.entry((host.ip.clone(), service.port)).or_default();
            for name in names {
                if !entry.contains(&name) {
                    entry.push(name);
                }
            }
        }
    }
    let mut specific = std::collections::HashSet::new();
    for hypothesis in &hypotheses {
        // A version lead is a note about a product version, not an active
        // approach. It must not retire the connectivity check for a port: a
        // lead on an unnamed listener says nothing about what is listening.
        if !hypothesis.check_id.is_empty()
            && hypothesis.check_id != GENERIC_RULE_ID
            && hypothesis.check_id != GENERIC_CONNECT_ID
            && hypothesis.check_class != "version"
        {
            specific.insert((hypothesis.host.clone(), hypothesis.port as i32));
        }
    }
    for hypothesis in hypotheses {
        if hypothesis.check_id != GENERIC_RULE_ID && hypothesis.check_id != GENERIC_CONNECT_ID {
            continue;
        }
        if !only_hosts.is_empty() && !only_hosts.contains(&hypothesis.host) {
            continue;
        }
        let key = (hypothesis.host.clone(), hypothesis.port as i32);
        let service = hypothesis.service.to_ascii_lowercase();
        let stale = if service.is_empty() {
            !current.contains_key(&key)
        } else {
            current
                .get(&key)
                .map(|names| !names.iter().any(|name| name == &service))
                .unwrap_or(true)
        };
        if stale || specific.contains(&key) {
            let _ = store.delete_unused_generic_hypothesis(&engagement.id, &hypothesis.id);
        }
    }
    Ok(())
}

fn open_ports_by_host(store: &Store, run_id: &str) -> BTreeMap<String, BTreeMap<i32, String>> {
    let mut map: BTreeMap<String, BTreeMap<i32, String>> = BTreeMap::new();
    for host in store.net_hosts(run_id).unwrap_or_default() {
        map.entry(host.ip).or_default();
    }
    for port in store.net_ports(run_id).unwrap_or_default() {
        if port.state == "open" {
            map.entry(port.ip)
                .or_default()
                .insert(port.port as i32, port.service);
        }
    }
    map
}

/// Compare the two most recent completed runs: new/removed hosts and open ports.
fn build_diff(store: &Store, engagement: &Engagement) -> Value {
    let runs: Vec<NetRun> = store
        .net_runs_for_engagement(&engagement.id)
        .unwrap_or_default()
        .into_iter()
        .filter(|run| matches!(run.status.as_str(), "done" | "error" | "cancelled"))
        .collect();
    if runs.len() < 2 {
        return json!({
            "available": false,
            "note": "Need at least two completed runs to compare.",
        });
    }
    let head = &runs[0];
    let base = &runs[1];
    let head_ports = open_ports_by_host(store, &head.id);
    let base_ports = open_ports_by_host(store, &base.id);

    let hosts_added: Vec<String> = head_ports
        .keys()
        .filter(|ip| !base_ports.contains_key(*ip))
        .cloned()
        .collect();
    let hosts_removed: Vec<String> = base_ports
        .keys()
        .filter(|ip| !head_ports.contains_key(*ip))
        .cloned()
        .collect();
    let mut ports_added = Vec::new();
    let mut ports_removed = Vec::new();
    for (ip, ports) in &head_ports {
        for (port, service) in ports {
            if !base_ports
                .get(ip)
                .map(|known| known.contains_key(port))
                .unwrap_or(false)
            {
                ports_added.push(json!({
                    "host": ip,
                    "port": port,
                    "service": service,
                }));
            }
        }
    }
    for (ip, ports) in &base_ports {
        for (port, service) in ports {
            if !head_ports
                .get(ip)
                .map(|known| known.contains_key(port))
                .unwrap_or(false)
            {
                ports_removed.push(json!({
                    "host": ip,
                    "port": port,
                    "service": service,
                }));
            }
        }
    }

    json!({
        "available": true,
        "base": {
            "id": base.id,
            "profile": base.profile,
            "engine": base.engine,
            "created_at": base.created_at,
        },
        "head": {
            "id": head.id,
            "profile": head.profile,
            "engine": head.engine,
            "created_at": head.created_at,
        },
        "hosts_added": hosts_added,
        "hosts_removed": hosts_removed,
        "ports_added": ports_added,
        "ports_removed": ports_removed,
    })
}

/// The view keeps one current hypothesis per host:port where a specific
/// approach exists, and hides a generic whose service name no longer matches
/// the current evidence. Checked rows stay in the audit; nothing is destroyed.
fn visible_hypotheses(hypotheses: &[Hypothesis], hosts: &[HostEvidence]) -> Vec<Hypothesis> {
    let mut current: HashMap<(String, i32), Vec<String>> = HashMap::new();
    for host in hosts {
        for service in open_services(host) {
            let names = service_names(service);
            let entry = current.entry((host.ip.clone(), service.port)).or_default();
            for name in names {
                if !entry.contains(&name) {
                    entry.push(name);
                }
            }
        }
    }
    let mut specific = std::collections::HashSet::new();
    for hypothesis in hypotheses {
        if !hypothesis.check_id.is_empty()
            && hypothesis.check_id != GENERIC_RULE_ID
            && hypothesis.check_id != GENERIC_CONNECT_ID
        {
            specific.insert((hypothesis.host.clone(), hypothesis.port as i32));
        }
    }
    hypotheses
        .iter()
        .filter(|hypothesis| {
            if hypothesis.check_id != GENERIC_RULE_ID && hypothesis.check_id != GENERIC_CONNECT_ID {
                return true;
            }
            let key = (hypothesis.host.clone(), hypothesis.port as i32);
            let service = hypothesis.service.to_ascii_lowercase();
            let stale = if service.is_empty() {
                !current.contains_key(&key)
            } else {
                current
                    .get(&key)
                    .map(|names| !names.iter().any(|name| name == &service))
                    .unwrap_or(true)
            };
            !stale && !specific.contains(&key)
        })
        .cloned()
        .collect()
}

fn engagement_response(store: &Store, engagement: &Engagement) -> Response {
    let runs = match store.net_runs_for_engagement(&engagement.id) {
        Ok(runs) => runs,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let hosts = match collect_evidence(store, engagement) {
        Ok(hosts) => hosts,
        Err(error) => return Response::json(500, json!({ "error": error })),
    };
    let (digest, context_tokens) = build_digest(engagement, &runs, &hosts);
    let diff = build_diff(store, engagement);
    let all_hypotheses = match store.hypotheses(&engagement.id) {
        Ok(hypotheses) => hypotheses,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let hypotheses = visible_hypotheses(&all_hypotheses, &hosts);
    let assistant_runs = store.assistant_runs(&engagement.id, 10).unwrap_or_default();
    let findings = store.findings(&engagement.id).unwrap_or_default();
    let checks = store
        .engagement_checks(&engagement.id, 50)
        .unwrap_or_default();
    let audit = store.audit_events(&engagement.id).unwrap_or_default();
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for hypothesis in &hypotheses {
        *counts.entry(hypothesis.host.as_str()).or_default() += 1;
    }
    let clusters = cluster_signals(&hosts);
    let cohorts = cohort_analysis(&hosts);
    let next_probe = select_next_probe(&hypotheses, &cohorts);
    let graph = graph_view(
        &hosts,
        &hypotheses,
        &cohorts,
        crate::vapt_queue::stop_requested(&engagement.id),
    );
    let coverage = port_coverage(&hosts, &hypotheses);
    let host_views: Vec<Value> = hosts
        .iter()
        .map(|host| {
            let mut view = host_view(host);
            view["hypothesis_count"] = json!(counts.get(host.ip.as_str()).copied().unwrap_or(0));
            if let Some(cohort) = cohorts.by_ip.get(&host.ip) {
                view["cohort"] = json!({
                    "id": cohort.id,
                    "size": cohort.members.len(),
                    "members": &cohort.members,
                    "shared": &cohort.shared,
                    "outliers": &cohort.outliers,
                });
            }
            let mut extra: Vec<String> = clusters.get(&host.ip).cloned().unwrap_or_default();
            extra.extend(cohorts.signals.get(&host.ip).cloned().unwrap_or_default());
            if !extra.is_empty() {
                let mut signals: Vec<String> = view["signals"]
                    .as_array()
                    .map(|rows| {
                        rows.iter()
                            .filter_map(|row| row.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                signals.extend(extra);
                view["honeypot_score"] = json!(honeypot_score(&signals));
                view["possible_honeypot"] = json!(possible_honeypot(&signals));
                view["signals"] = json!(signals);
            }
            view
        })
        .collect();
    let mut engagement_json = engagement_view(engagement);
    engagement_json["hypothesis_count"] = json!(hypotheses.len());
    // Live chain progress (phase/tested/findings/failed) while the background
    // assess worker runs; null once nothing is in flight.
    engagement_json["assess_progress"] =
        assess_progress(&engagement.id).unwrap_or(serde_json::Value::Null);
    Response::json(
        200,
        json!({
            "engagement": engagement_json,
            "runs": runs.iter().map(|run| json!({
                "id": run.id,
                "cidr": run.cidr,
                "engine": run.engine,
                "profile": run.profile,
                "status": run.status,
                "created_at": run.created_at,
            })).collect::<Vec<Value>>(),
            "hosts": host_views,
            "digest": digest,
            "diff": diff,
            "hypotheses": hypotheses.iter().map(hypothesis_view).collect::<Vec<Value>>(),
            "next_probe": next_probe,
            "graph": graph,
            "port_coverage": coverage,
            "findings": findings.iter().map(finding_view).collect::<Vec<Value>>(),
            "checks": checks.iter().map(check_view).collect::<Vec<Value>>(),
            "audit": audit.iter().map(audit_view).collect::<Vec<Value>>(),
            "assistant_runs": assistant_runs.iter().map(|run| json!({
                "id": run.id,
                "model": run.model,
                "purpose": run.purpose,
                "input_tokens": run.input_tokens,
                "output_tokens": run.output_tokens,
                "context_tokens": run.context_tokens,
                "cache_hits": run.cache_hits,
                "escalations": run.escalations,
                "note": run.note,
                "created_at": run.created_at,
            })).collect::<Vec<Value>>(),
            "budget": {
                "token_budget": engagement.token_budget,
                "tokens_used": engagement.input_tokens + engagement.output_tokens,
                "input_tokens": engagement.input_tokens,
                "output_tokens": engagement.output_tokens,
                "context_tokens": context_tokens,
                "context_total": engagement.context_tokens,
                "calls": engagement.assistant_calls,
                "cache_hits": engagement.cache_hits,
                "remaining": (engagement.token_budget
                    - (engagement.input_tokens + engagement.output_tokens)).max(0),
                "mode": "rules",
            },
        }),
    )
}

/// `POST /api/m/netvapt/engagements` - create an engagement from a discovery run and
/// immediately compile the first hypothesis set.
pub fn create(store: Option<&Store>, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };
    let run_id = body["run_id"].as_str().unwrap_or("").trim();
    if run_id.is_empty() {
        return Response::json(400, json!({ "error": "run_id is required" }));
    }
    // A request may carry the scope the operator decided on; a bad scope is a
    // 400 here, not a silent default.
    let scope_json = if body.get("scope").is_some_and(|scope| !scope.is_null()) {
        match crate::vapt_scope::parse_scope_body(&body["scope"]) {
            Ok(spec) => crate::vapt_scope::scope_json(&spec),
            Err(error) => return Response::json(400, json!({ "error": error })),
        }
    } else {
        String::new()
    };
    match create_for_run(
        store,
        run_id,
        body["authorization"].as_str().unwrap_or(""),
        &scope_json,
    ) {
        Ok((engagement, created, cache_hits, context_tokens)) => Response::json(
            201,
            json!({
                "id": engagement.id,
                "hypotheses_created": created,
                "cache_hits": cache_hits,
                "context_tokens": context_tokens,
                "run_id": run_id,
            }),
        ),
        Err(error) => Response::json(500, json!({ "error": error })),
    }
}

/// Create an engagement from a completed discovery run and compile the first
/// hypothesis set. Extracted from `create` so the discovery completion path can
/// call it directly — the flow does not need the operator to press the button.
pub fn create_for_run(
    store: &Store,
    run_id: &str,
    authorization: &str,
    scope_json: &str,
) -> Result<(Engagement, usize, i64, i64), String> {
    let run = match store.get_net_run(run_id) {
        Ok(Some(run)) => run,
        Ok(None) => return Err("net run not found".to_string()),
        Err(error) => return Err(error.to_string()),
    };
    if !run.engagement_id.is_empty() {
        // Already linked: return the existing engagement rather than duplicating.
        if let Ok(Some(existing)) = store.get_engagement(&run.engagement_id) {
            return Ok((existing, 0, 0, 0));
        }
        return Err("run belongs to a missing engagement".to_string());
    }
    let engagement = Engagement {
        id: new_id("eng"),
        name: run.cidr.clone(),
        cidr: run.cidr.clone(),
        iface: run.iface.clone(),
        authorization: authorization.to_string(),
        scope_json: scope_json.to_string(),
        token_budget: DEFAULT_TOKEN_BUDGET,
        tokens_used: 0,
        cache_hits: 0,
        status: "open".to_string(),
        created_at: now_rfc3339_nano(),
        knowledge_version: crate::knowledge::load().knowledge_version.clone(),
        hypothesis_count: 0,
        finding_count: 0,
        assistant_calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        context_tokens: 0,
    };
    store
        .create_engagement(&engagement)
        .map_err(|error| error.to_string())?;
    store
        .set_net_run_engagement(run_id, &engagement.id)
        .map_err(|error| error.to_string())?;
    let _ = store.record_audit_event(&AuditEvent {
        id: new_id("audit"),
        engagement_id: engagement.id.clone(),
        kind: "engagement_created".to_string(),
        actor: crate::vapt_scope::DEFAULT_ACTOR.to_string(),
        detail_json: json!({
            "run_id": run_id,
            "cidr": engagement.cidr,
            "iface": engagement.iface,
            "scope": engagement.scope_json,
        })
        .to_string(),
        created_at: now_rfc3339_nano(),
    });
    let (created, cache_hits, context_tokens) =
        analyze_engagement(store, &engagement, &std::collections::HashSet::new())?;
    Ok((engagement, created, cache_hits, context_tokens))
}

/// `GET /api/m/netvapt/engagements`
pub fn list(store: Option<&Store>) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    match store.list_engagements(50) {
        Ok(engagements) => Response::json(
            200,
            json!({
                "engagements": engagements.iter().map(engagement_view).collect::<Vec<Value>>(),
            }),
        ),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

/// `GET /api/m/netvapt/engagements/{id}`
pub fn get(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    match store.get_engagement(id) {
        Ok(Some(engagement)) => engagement_response(store, &engagement),
        Ok(None) => Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

/// `POST /api/m/netvapt/engagements/{id}/analyze` - recompile and add new hypotheses.
/// Optional `{"hosts":[...]}` limits the recompilation to selected devices.
pub fn analyze(store: Option<&Store>, id: &str, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let selected: std::collections::HashSet<String> =
        serde_json::from_slice::<Value>(&request.body)
            .ok()
            .and_then(|body| {
                body["hosts"].as_array().map(|hosts| {
                    hosts
                        .iter()
                        .filter_map(|host| host.as_str())
                        .map(str::to_string)
                        .collect()
                })
            })
            .unwrap_or_default();
    let engagement = match store.get_engagement(id) {
        Ok(Some(engagement)) => engagement,
        Ok(None) => return Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    match analyze_engagement(store, &engagement, &selected) {
        Ok((created, cache_hits, context_tokens)) => {
            let refreshed = store
                .get_engagement(id)
                .ok()
                .flatten()
                .unwrap_or(engagement);
            let mut response = engagement_response(store, &refreshed);
            // Keep the response body JSON while adding the run summary.
            if let Ok(mut value) = serde_json::from_slice::<Value>(&response.body) {
                value["analyze"] = json!({
                    "created": created,
                    "cache_hits": cache_hits,
                    "context_tokens": context_tokens,
                });
                if let Ok(body) = serde_json::to_vec(&value) {
                    response.body = body;
                }
            }
            response
        }
        Err(error) => Response::json(500, json!({ "error": error })),
    }
}

/// `POST /api/m/netvapt/engagements/{id}/hypotheses/{hypothesis}` - confirm or dismiss.
pub fn set_hypothesis(
    store: Option<&Store>,
    engagement_id: &str,
    hypothesis_id: &str,
    request: &Request,
) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };
    let status = body["status"].as_str().unwrap_or("").trim();
    if !matches!(status, "proposed" | "confirmed" | "dismissed") {
        return Response::json(
            400,
            json!({ "error": "status must be proposed, confirmed or dismissed" }),
        );
    }
    let belongs = store
        .hypotheses(engagement_id)
        .map(|rows| rows.iter().any(|row| row.id == hypothesis_id))
        .unwrap_or(false);
    if !belongs {
        return Response::json(404, json!({ "error": "hypothesis not found" }));
    }
    match store.set_hypothesis_status(hypothesis_id, status) {
        Ok(true) => Response::json(200, json!({ "updated": true, "status": status })),
        Ok(false) => Response::json(404, json!({ "error": "hypothesis not found" })),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

// -- P1: safe checks, findings, report ---------------------------------------

struct CheckOutcome {
    verdict: String,
    title: String,
    summary: String,
    severity: String,
    evidence: String,
    remediation: String,
    details: Value,
}

fn clip(text: &str, max: usize) -> String {
    let trimmed = text.trim();
    let mut out: String = trimmed.chars().take(max).collect();
    if trimmed.chars().count() > max {
        out.push_str("...");
    }
    out
}

fn remediation(check_id: &str) -> &'static str {
    match check_id {
        "smb-signing" => "Require SMB signing (and preferably SMB encryption) via Group Policy.",
        "smbv1" => "Disable SMBv1 on the host and across the network.",
        "smb-discovery" => "Restrict SMB to trusted segments and remove legacy SMB features.",
        "msrpc-exposed" | "msrpc-rpcdump" => {
            "Restrict MSRPC to management networks and block endpoint-mapper access from user segments."
        }
        "smb-ms17" => "Apply the MS17-010 security update and remove SMBv1.",
        "vmware-tls" => {
            "Use a valid management certificate and disable weak TLS versions on the VMware management plane."
        }
        "rdp-exposed" => "Restrict RDP to management networks and require NLA with TLS.",
        "winrm-exposed" => {
            "Restrict WinRM to management hosts; require HTTPS and strong authentication."
        }
        "telnet-exposed" => "Disable Telnet and migrate to SSH.",
        "ftp-exposed" => "Disable anonymous FTP; use SFTP or FTPS.",
        "redis-open" => "Bind Redis to a private interface and enable authentication.",
        "mongo-open" => "Enable MongoDB authentication and restrict network exposure.",
        "elastic-open" => "Enable Elasticsearch security and restrict the HTTP API.",
        "memcached-open" => {
            "Bind Memcached to private interfaces/firewall it; enable SASL where supported."
        }
        "database-exposed" => {
            "Restrict the database port to application hosts and require strong authentication."
        }
        "tls-endpoint" => "Renew and validate the certificate, and disable weak protocol versions.",
        "http-surface" => "Remove version headers and restrict administrative HTTP surfaces.",
        "printer-exposed" => "Segment printers and disable raw/IPP exposure where possible.",
        "nfs-exposed" => "Restrict NFS exports to known hosts and use root_squash.",
        "vnc-exposed" => "Restrict VNC, require strong authentication, and tunnel it.",
        "ssh-exposed" => "Restrict SSH access and enforce key-based authentication.",
        "vmware-auth-exposed" => {
            "Isolate VMware management interfaces and restrict the authentication daemon to management hosts."
        }
        "service-exposed" => {
            "Identify the listener, then restrict it to the intended network or disable it."
        }
        _ => "Review the service exposure and restrict it to the intended network.",
    }
}

fn positive(
    check_id: &str,
    title: &str,
    summary: &str,
    severity: &str,
    output: &str,
) -> CheckOutcome {
    CheckOutcome {
        verdict: "confirmed".to_string(),
        title: title.to_string(),
        summary: summary.to_string(),
        severity: severity.to_string(),
        evidence: clip(output, 1500),
        remediation: remediation(check_id).to_string(),
        details: Value::Null,
    }
}

fn negative(output: &str, summary: &str) -> CheckOutcome {
    CheckOutcome {
        verdict: "negative".to_string(),
        title: String::new(),
        summary: summary.to_string(),
        severity: "info".to_string(),
        evidence: clip(output, 1500),
        remediation: String::new(),
        details: Value::Null,
    }
}

fn unclear(output: &str) -> CheckOutcome {
    CheckOutcome {
        verdict: "inconclusive".to_string(),
        title: String::new(),
        summary: "The check completed, but its output neither confirmed nor denied the hypothesis."
            .to_string(),
        severity: "info".to_string(),
        evidence: clip(output, 1500),
        remediation: String::new(),
        details: Value::Null,
    }
}

fn tls_details(output: &str) -> Value {
    let mut subject = String::new();
    let mut issuer = String::new();
    let mut not_after = String::new();
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        // openssl prints `subject=CN = app.example.com` (3.x) and
        // `subject: /CN=app.example.com` (older), and the nmap wrapper prefixes
        // each line with `|`. The field name is what precedes the separator on
        // the line; the value follows it.
        for separator in ['=', ':'] {
            let Some((name, value)) = line.split_once(separator) else {
                continue;
            };
            let field = name
                .trim()
                .trim_start_matches('|')
                .trim()
                .trim_start_matches(|c: char| !c.is_ascii_alphabetic());
            let value = value.trim();
            if field.eq_ignore_ascii_case("subject") && subject.is_empty() {
                subject = value.to_string();
                break;
            }
            if field.eq_ignore_ascii_case("issuer") && issuer.is_empty() {
                issuer = value.to_string();
                break;
            }
        }
        if lower.contains("not valid after") || lower.contains("notafter") {
            if let Some((_, value)) = line.split_once(':') {
                let value = value.trim();
                if !value.is_empty() {
                    not_after = value.to_string();
                }
            }
        }
    }
    json!({
        "subject": subject,
        "issuer": issuer,
        "not_after": not_after,
    })
}

fn http_details(output: &str) -> Value {
    let mut server = String::new();
    let mut title = String::new();
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        let Some((_, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if lower.contains("server:") && server.is_empty() {
            server = value.to_string();
        } else if (lower.contains("http-title:") || lower.contains("<title")) && title.is_empty() {
            title = value.to_string();
        }
    }
    json!({ "server": server, "title": title })
}

fn rpcdump_ports(output: &str) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for line in output.lines() {
        let Some(start) = line.find("ncacn_ip_tcp:") else {
            continue;
        };
        let rest = &line[start + 13..];
        let Some(open) = rest.find('[') else {
            continue;
        };
        let Some(close) = rest[open + 1..].find(']') else {
            continue;
        };
        if let Ok(port) = rest[open + 1..open + 1 + close].parse::<u16>() {
            if port > 0 && port != 135 {
                ports.insert(port);
            }
        }
    }
    ports.into_iter().take(8).collect()
}

fn rpcdump_hostname(output: &str) -> Option<String> {
    for line in output.lines() {
        let Some(index) = line.find("ncacn_np:\\\\") else {
            continue;
        };
        let rest = &line[index + 11..];
        let name = rest
            .split('[')
            .next()
            .unwrap_or("")
            .split('\\')
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

fn smb_share_names(output: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('|') {
            let rest = rest.trim();
            if let Some(start) = rest.find("\\\\") {
                let tail = &rest[start + 2..];
                if let Some(name) = tail.rsplit('\\').next() {
                    let name = name.trim().trim_end_matches(':').trim();
                    if !name.is_empty() {
                        names.push(name.to_string());
                    }
                }
            }
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() >= 2
            && matches!(
                tokens[1].to_ascii_lowercase().as_str(),
                "disk" | "ipc" | "printer" | "special" | "device"
            )
        {
            names.push(tokens[0].to_string());
        }
    }
    names.sort();
    names.dedup();
    names
}

fn interpret_smb(claim: &str, output: &str) -> CheckOutcome {
    let lower = output.to_ascii_lowercase();
    let denied = lower.contains("nt_status_access_denied")
        || lower.contains("logon_failure")
        || lower.contains("access denied");
    let dialects = lower.contains("dialects:")
        || lower.contains("smb-protocols")
        || lower.contains("smb2")
        || lower.contains("smb 2");
    let smb1 = lower.contains("nt lm 0.12") || (lower.contains("smb1") && lower.contains("1.0"));
    let share_names = smb_share_names(output);
    let shares = !share_names.is_empty();
    let admin = share_names.iter().any(|name| name.ends_with('$'));
    let sysvol = share_names
        .iter()
        .any(|name| name.eq_ignore_ascii_case("sysvol") || name.eq_ignore_ascii_case("netlogon"));
    let encryption = lower.contains("encryption");
    let compression = lower.contains("compression");
    let multichannel = lower.contains("multi-channel") || lower.contains("multi_channel");
    let unix = lower.contains("unix") || lower.contains("posix");
    let signing_off = lower.contains("message_signing: disabled")
        || lower.contains("signing enabled but not required")
        || lower.contains("signing: disabled");
    let anonymous_ok = lower.contains("anonymous login successful");
    let listing_denied = lower.contains("nt_status_access_denied listing");

    if claim.contains("negotiate fingerprint") || claim.contains("dialect ceiling") {
        if dialects {
            negative(output, "SMB dialect negotiation was observed.")
        } else {
            unclear(output)
        }
    } else if claim.contains("SMB1 still enabled") || claim.contains("SMB1 removal") {
        if smb1 {
            positive(
                "smb-readonly",
                "SMBv1 is enabled",
                "The SMB service accepted the legacy SMB1 dialect.",
                "high",
                output,
            )
        } else if dialects {
            negative(output, "SMBv1 is disabled; only SMB2/3 dialects responded.")
        } else {
            unclear(output)
        }
    } else if claim.contains("share enumeration") {
        if shares {
            positive(
                "smb-readonly",
                "Anonymous share enumeration succeeded",
                "The SMB service returned its share list to an unauthenticated client.",
                "low",
                output,
            )
        } else if denied || anonymous_ok {
            negative(
                output,
                "The anonymous session was accepted, but no share list was returned.",
            )
        } else {
            unclear(output)
        }
    } else if claim.contains("hidden and administrative shares") {
        if admin {
            positive(
                "smb-readonly",
                "Administrative shares are visible",
                "The anonymous share list exposes administrative or IPC shares.",
                "low",
                output,
            )
        } else if shares || anonymous_ok {
            negative(output, "No administrative shares were visible anonymously.")
        } else {
            unclear(output)
        }
    } else if claim.contains("share remarks") {
        if shares {
            positive(
                "smb-readonly",
                "Share metadata is visible",
                "The share list includes names or remarks visible to the client.",
                "info",
                output,
            )
        } else if denied || anonymous_ok {
            negative(output, "No share metadata was returned anonymously.")
        } else {
            unclear(output)
        }
    } else if claim.contains("null session") {
        if anonymous_ok || shares || admin {
            positive(
                "smb-readonly",
                "Anonymous SMB session is accepted",
                if listing_denied {
                    "Anonymous login succeeded; the IPC$ listing was denied."
                } else {
                    "An unauthenticated session returned share information."
                },
                "high",
                output,
            )
        } else if denied {
            negative(output, "The anonymous session was refused.")
        } else {
            unclear(output)
        }
    } else if claim.contains("anonymous read of SYSVOL") {
        if sysvol {
            positive(
                "smb-readonly",
                "SYSVOL/NETLOGON is visible anonymously",
                "The anonymous share list exposes a domain logon share.",
                "high",
                output,
            )
        } else if denied {
            negative(output, "No anonymous SYSVOL/NETLOGON access was observed.")
        } else {
            unclear(output)
        }
    } else if claim.contains("encryption capability") {
        if encryption && (shares || denied) {
            positive(
                "smb-readonly",
                "SMB encryption is optional",
                "The server advertises encryption while a plaintext SMB session is accepted.",
                "medium",
                output,
            )
        } else if encryption {
            unclear(output)
        } else {
            negative(output, "SMB encryption capability was not advertised.")
        }
    } else if claim.contains("compression capability") {
        if compression {
            positive(
                "smb-readonly",
                "SMB compression is advertised",
                "The negotiate response advertises SMB compression support.",
                "info",
                output,
            )
        } else {
            negative(output, "SMB compression was not advertised.")
        }
    } else if claim.contains("multi-channel") {
        if multichannel {
            positive(
                "smb-readonly",
                "SMB multi-channel is advertised",
                "The negotiate response advertises multi-channel support.",
                "info",
                output,
            )
        } else {
            negative(output, "SMB multi-channel was not advertised.")
        }
    } else if claim.contains("Unix extensions") {
        if unix {
            positive(
                "smb-readonly",
                "Samba Unix extensions are advertised",
                "The SMB service advertises Unix/POSIX extensions.",
                "low",
                output,
            )
        } else {
            negative(output, "Unix/POSIX extensions were not advertised.")
        }
    } else if claim.contains("SMB1 signing") {
        if signing_off {
            positive(
                "smb-readonly",
                "Legacy SMB signing is not required",
                "The SMB1 security mode allows unsigned sessions.",
                "medium",
                output,
            )
        } else if lower.contains("message_signing: required") {
            negative(output, "Legacy SMB signing is required.")
        } else {
            unclear(output)
        }
    } else {
        unclear(output)
    }
}

fn interpret(check_id: &str, _port: i32, output: &str) -> CheckOutcome {
    let lower = output.to_ascii_lowercase();
    match check_id {
        "smb-signing" => {
            if lower.contains("signing: disabled")
                || lower.contains("message signing enabled but not required")
                || lower.contains("signing enabled but not required")
            {
                positive(
                    check_id,
                    "SMB signing is not required",
                    "The SMB service accepts sessions without signing, enabling relay attacks.",
                    "high",
                    output,
                )
            } else if lower.contains("signing: enabled and required")
                || lower.contains("message signing enabled and required")
            {
                negative(output, "SMB signing is enabled and required.")
            } else {
                unclear(output)
            }
        }
        "smbv1" => {
            if lower.contains("smbv1: true")
                || lower.contains("smbv1: 1")
                || lower.contains("smb1: true")
            {
                positive(
                    check_id,
                    "SMBv1 is enabled",
                    "Legacy SMBv1 is enabled on the host.",
                    "high",
                    output,
                )
            } else if lower.contains("smbv1: false") || lower.contains("smb1: false") {
                negative(output, "SMBv1 is disabled.")
            } else if lower.contains("dialects:")
                && !lower.contains("1.0")
                && !lower.contains("nt lm 0.12")
            {
                // `smb-protocols` lists dialects but does not print an SMBv1 boolean.
                negative(output, "SMBv1 is disabled; only SMB2/3 dialects responded.")
            } else {
                unclear(output)
            }
        }
        "smb-discovery" => {
            if lower.contains("computer name:")
                || lower.contains("domain name:")
                || lower.contains("os:")
            {
                positive(
                    check_id,
                    "SMB discloses host and domain details",
                    "SMB negotiation exposes the OS, hostname or domain.",
                    "medium",
                    output,
                )
            } else {
                unclear(output)
            }
        }
        "rdp-exposed" => {
            if lower.contains("target_name")
                || lower.contains("netbios_computer_name")
                || lower.contains("dns_computer_name")
                || lower.contains("target name")
            {
                positive(
                    check_id,
                    "RDP discloses host information",
                    "RDP negotiation exposes the host/domain identity.",
                    "medium",
                    output,
                )
            } else {
                unclear(output)
            }
        }
        "ftp-exposed" => {
            if lower.contains("anonymous ftp login allowed") {
                positive(
                    check_id,
                    "Anonymous FTP access is allowed",
                    "The FTP service accepts anonymous logins.",
                    "high",
                    output,
                )
            } else if lower.contains("anonymous ftp login not allowed")
                || lower.contains("not allowed")
            {
                negative(output, "Anonymous FTP access is not allowed.")
            } else {
                unclear(output)
            }
        }
        "redis-open" => {
            if lower.contains("+pong") || lower.contains("redis_version") {
                positive(
                    check_id,
                    "Redis is unauthenticated",
                    "Redis responds to PING/INFO without authentication.",
                    "critical",
                    output,
                )
            } else if lower.contains("noauth") {
                negative(output, "Redis requires authentication.")
            } else {
                unclear(output)
            }
        }
        "mongo-open" => {
            if lower.contains("mongodb") || lower.contains("ismaster") {
                positive(
                    check_id,
                    "MongoDB is exposed",
                    "MongoDB information was returned without authentication.",
                    "critical",
                    output,
                )
            } else if lower.contains("requires authentication") || lower.contains("unauthorized") {
                negative(output, "MongoDB requires authentication.")
            } else {
                unclear(output)
            }
        }
        "elastic-open" => {
            if lower.contains("cluster_name") || lower.contains("tagline") {
                positive(
                    check_id,
                    "Elasticsearch is unauthenticated",
                    "The Elasticsearch HTTP API returned cluster information.",
                    "high",
                    output,
                )
            } else if lower.contains("security_exception")
                || lower.contains("401 unauthorized")
                || lower.contains("missing authentication")
            {
                negative(output, "Elasticsearch rejects unauthenticated requests.")
            } else if lower.contains("http/") {
                positive(
                    check_id,
                    "Elasticsearch endpoint responds",
                    "The endpoint is reachable; authentication posture is unclear.",
                    "medium",
                    output,
                )
            } else {
                unclear(output)
            }
        }
        "memcached-open" => {
            if lower.contains("stat ") {
                positive(
                    check_id,
                    "Memcached is exposed",
                    "Memcached returned statistics without authentication.",
                    "high",
                    output,
                )
            } else if lower.contains("error") {
                negative(output, "Memcached rejected the stats request.")
            } else {
                unclear(output)
            }
        }
        "nfs-exposed" => {
            if output.contains('/')
                && !lower.contains("not found")
                && !lower.contains("access denied")
                && !lower.contains("permission denied")
            {
                positive(
                    check_id,
                    "NFS exports are readable",
                    "The NFS server returned an export list.",
                    "high",
                    output,
                )
            } else if lower.contains("not found")
                || lower.contains("access denied")
                || lower.contains("permission denied")
            {
                negative(output, "The NFS export list was not readable.")
            } else {
                unclear(output)
            }
        }
        "vnc-exposed" => {
            if lower.contains("vnc") || lower.contains("authentication:") {
                positive(
                    check_id,
                    "VNC is exposed",
                    "The VNC service answered the version/authentication probe.",
                    "high",
                    output,
                )
            } else {
                unclear(output)
            }
        }
        "tls-endpoint" => {
            let mut outcome = if lower.contains("expired") {
                positive(
                    check_id,
                    "TLS certificate is expired",
                    "The TLS certificate is past its validity window.",
                    "high",
                    output,
                )
            } else if lower.contains("self-signed") || lower.contains("self signed") {
                positive(
                    check_id,
                    "TLS certificate is self-signed",
                    "The certificate chain is not anchored to a trusted CA.",
                    "high",
                    output,
                )
            } else if lower.contains("subject:") || lower.contains("issuer:") {
                positive(
                    check_id,
                    "TLS certificate is exposed",
                    "The certificate was readable; verify expiry, SANs and chain.",
                    "medium",
                    output,
                )
            } else {
                unclear(output)
            };
            outcome.details = tls_details(output);
            outcome
        }
        "http-surface" => {
            let server = output
                .lines()
                .find(|line| line.to_ascii_lowercase().contains("server:"))
                .unwrap_or("")
                .trim();
            let mut outcome = if !server.is_empty() {
                positive(
                    check_id,
                    "HTTP headers disclose server information",
                    server,
                    "low",
                    output,
                )
            } else if lower.contains("http/") || lower.contains("<title") {
                positive(
                    check_id,
                    "HTTP service responds",
                    "The HTTP endpoint returned a response; inspect the title and headers.",
                    "low",
                    output,
                )
            } else {
                unclear(output)
            };
            outcome.details = http_details(output);
            outcome
        }
        "winrm-exposed" => {
            if lower.contains("http/") || lower.contains("wsman") {
                positive(
                    check_id,
                    "WinRM endpoint responds",
                    "The WinRM management endpoint is reachable.",
                    "high",
                    output,
                )
            } else {
                unclear(output)
            }
        }
        "ssh-exposed" => {
            if lower.contains("ssh-") || lower.contains("auth methods") {
                positive(
                    check_id,
                    "SSH authentication methods are exposed",
                    "SSH answered and exposed its authentication methods.",
                    "low",
                    output,
                )
            } else {
                unclear(output)
            }
        }
        "telnet-exposed" => positive(
            check_id,
            "Telnet service is exposed",
            "The Telnet port accepted a read-only connection.",
            "high",
            output,
        ),
        "printer-exposed" => positive(
            check_id,
            "Printer service is exposed",
            "The printer/IPP port accepted a read-only connection.",
            "medium",
            output,
        ),
        "database-exposed" => positive(
            check_id,
            "Database service is exposed",
            "The database port accepted a read-only connection.",
            "medium",
            output,
        ),
        "vmware-auth-exposed" => {
            if lower.contains("vmware") || lower.contains("version") {
                positive(
                    check_id,
                    "VMware Authentication Daemon responds",
                    "The VMware management service answered its version probe.",
                    "high",
                    output,
                )
            } else {
                unclear(output)
            }
        }
        "smb-ms17" => {
            let vulnerable = lower.lines().any(|line| {
                let line = line.trim();
                line.contains("vulnerable") && !line.contains("not vulnerable")
            });
            if vulnerable {
                positive(
                    "smb-ms17",
                    "SMB is vulnerable to MS17-010",
                    "A non-exploiting NSE check reported the MS17-010 condition.",
                    "critical",
                    output,
                )
            } else if lower.contains("not vulnerable") {
                negative(output, "The MS17-010 check reported not vulnerable.")
            } else {
                unclear(output)
            }
        }
        "vmware-tls" => {
            if lower.contains("protocol version")
                || lower.contains("peer certificate")
                || lower.contains("connection established")
            {
                positive(
                    "vmware-tls",
                    "VMware management TLS endpoint",
                    "The management endpoint completed a TLS handshake; review its certificate and protocol version.",
                    "medium",
                    output,
                )
            } else if lower.contains("handshake failure")
                || lower.contains("no peer certificate")
                || lower.contains("connect:")
            {
                negative(
                    output,
                    "The management endpoint did not complete a TLS handshake.",
                )
            } else {
                unclear(output)
            }
        }
        "msrpc-rpcdump" => {
            let endpoints = lower.matches("uuid").count();
            let hostname = rpcdump_hostname(output);
            let coercion = ["spoolss", "efsrpc", "fsrvp", "ms-rprn", "ms-efsrpc"]
                .iter()
                .any(|name| lower.contains(name));
            if endpoints == 0 {
                if lower.contains("access denied") || lower.contains("logon_failure") {
                    negative(output, "The endpoint mapper refused anonymous enumeration.")
                } else {
                    unclear(output)
                }
            } else {
                let host_note = hostname
                    .as_deref()
                    .map(|name| format!(" Host: {name}."))
                    .unwrap_or_default();
                let (title, summary, severity) = if coercion {
                    (
                        "Coercion-relevant MSRPC interfaces exposed",
                        format!(
                            "Anonymous endpoint enumeration returned {endpoints} UUID(s){host_note} Coercion-relevant interfaces are present."
                        ),
                        "high",
                    )
                } else {
                    (
                        "MSRPC endpoint inventory exposed",
                        format!(
                            "Anonymous endpoint enumeration returned {endpoints} UUID(s){host_note}"
                        ),
                        "medium",
                    )
                };
                let mut outcome = positive("msrpc-rpcdump", title, &summary, severity, output);
                outcome.details = json!({
                    "endpoints": endpoints,
                    "hostname": hostname,
                    "coercion": coercion,
                    "dynamic_ports": rpcdump_ports(output),
                });
                outcome
            }
        }
        "msrpc-exposed" => {
            if lower.contains("epmapper")
                || lower.contains("lsarpc")
                || lower.contains("samr")
                || lower.contains("spoolss")
                || lower.contains("uuid")
                || lower.contains("endpoint")
            {
                positive(
                    "msrpc-exposed",
                    "MSRPC endpoint mapper exposes endpoints",
                    "The endpoint mapper returned endpoint information; review the interface list.",
                    "medium",
                    output,
                )
            } else if lower.contains("access denied") || lower.contains("logon_failure") {
                negative(output, "The endpoint mapper refused the query.")
            } else {
                unclear(output)
            }
        }
        "deep-service" => {
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            if lower.contains("open") {
                positive(
                    "deep-service",
                    "Deep-discovered endpoint identified",
                    "A port found by full TCP discovery answered a version probe.",
                    "info",
                    relevant,
                )
            } else {
                unclear(output)
            }
        }
        "dynamic-service" => {
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            if lower.contains("open") {
                positive(
                    "dynamic-service",
                    "Dynamic endpoint identified",
                    "A dynamic endpoint advertised by another service answered a version probe.",
                    "info",
                    relevant,
                )
            } else {
                unclear(output)
            }
        }
        "deep-discovery" => {
            let ports = parse_deep_ports(output);
            if ports.is_empty() {
                negative(output, "Deep discovery found no additional open ports.")
            } else {
                let mut outcome = positive(
                    "deep-discovery",
                    "Deep discovery found open endpoints",
                    &format!(
                        "Full TCP and top-100 UDP discovery found {} open endpoint(s).",
                        ports.len()
                    ),
                    "info",
                    output,
                );
                outcome.details = json!({ "open_ports": ports });
                outcome
            }
        }
        "udp-service" => {
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            if lower.contains("open") {
                positive(
                    "udp-service",
                    "UDP endpoint identified",
                    "The UDP endpoint answered a version probe.",
                    "info",
                    relevant,
                )
            } else if lower.contains("closed") {
                negative(output, "The UDP endpoint did not answer.")
            } else {
                unclear(output)
            }
        }
        "ntp-info" => {
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            if lower.contains("ntp v") {
                let mut outcome = positive(
                    "ntp-info",
                    "NTP service identified",
                    "The NTP client request received a server response.",
                    "info",
                    relevant,
                );
                outcome.details = json!({ "service_hint": "ntp" });
                outcome
            } else {
                unclear(relevant)
            }
        }
        "snmp-info" => {
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            if lower.contains("sysdescr") {
                let mut outcome = positive(
                    "snmp-info",
                    "SNMP public community accepted",
                    "A read-only SNMPv2c GET with community 'public' returned sysDescr.",
                    "medium",
                    relevant,
                );
                outcome.details = json!({ "service_hint": "snmp" });
                outcome
            } else {
                unclear(relevant)
            }
        }
        "http-headers" => {
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            if !lower.contains("http/") {
                let mut outcome = unclear(relevant);
                outcome.summary =
                    "No HTTP response was available to inspect security headers.".to_string();
                outcome
            } else {
                let missing: Vec<&str> = [
                    ("Strict-Transport-Security", "strict-transport-security"),
                    ("Content-Security-Policy", "content-security-policy"),
                    ("X-Frame-Options", "x-frame-options"),
                    ("X-Content-Type-Options", "x-content-type-options"),
                    ("Referrer-Policy", "referrer-policy"),
                ]
                .iter()
                .filter(|(_, header)| !lower.contains(header))
                .map(|(name, _)| *name)
                .collect();
                if missing.is_empty() {
                    negative(
                        relevant,
                        "The HTTP response carried the common security headers.",
                    )
                } else {
                    positive(
                        "http-headers",
                        "HTTP security headers missing",
                        &format!("Missing header(s): {}.", missing.join(", ")),
                        "low",
                        relevant,
                    )
                }
            }
        }
        "unidentified-probe" => {
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            let identified = lower.contains("http/")
                || lower.contains("server:")
                || lower.contains("subject=")
                || lower.contains("issuer=")
                || lower.contains("connected(")
                || lower.contains("ssh-")
                || lower.contains("spotify");
            if identified {
                let hint = if lower.contains("spotify") {
                    "spotify"
                } else if lower.contains("http/") || lower.contains("server:") {
                    "http"
                } else if lower.contains("subject=") || lower.contains("issuer=") {
                    "tls"
                } else {
                    ""
                };
                let mut outcome = positive(
                    "unidentified-probe",
                    "Service protocol identified",
                    "A read-only HTTP/TLS/banner probe identified the protocol on an unnamed port.",
                    "info",
                    relevant,
                );
                outcome.details = json!({ "service_hint": hint });
                outcome
            } else {
                let mut outcome = unclear(relevant);
                outcome.summary =
                    "No HTTP, TLS or banner response identified this unnamed service.".to_string();
                outcome
            }
        }
        "service-exposed" | "deep-vuln" | "udp-vuln" => {
            // Drop the broadcast/pre-scan block; the port's own report and script
            // output are what the operator needs to read.
            let relevant = output.rsplit("Nmap scan report").next().unwrap_or(output);
            let vulnerable = lower.lines().any(|line| {
                let line = line.trim();
                line.contains("vulnerable") && !line.contains("not vulnerable")
            });
            if vulnerable {
                positive(
                    check_id,
                    "Safe NSE reported a vulnerability",
                    "A safe NSE script reported the service as vulnerable; review the script output.",
                    "medium",
                    relevant,
                )
            } else {
                let mut outcome = unclear(relevant);
                outcome.summary =
                    "Safe NSE discovery completed; review the service details and script output."
                        .to_string();
                outcome
            }
        }
        "service-connect" => {
            let mut outcome = unclear(output);
            outcome.summary =
                "Direct read-only TCP banner probe completed on a filtered segment.".to_string();
            outcome
        }
        _ => unclear(output),
    }
}

fn run_command(program: &str, args: &[String], timeout: Duration) -> Result<String, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });
    let started = Instant::now();
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) => {}
            Err(error) => return Err(error.to_string()),
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            break true;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = child.wait();
    let output = stdout
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    let errors = stderr
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    if timed_out {
        return Err(format!("{program} timed out after {}s", timeout.as_secs()));
    }
    let mut combined = output;
    if !errors.trim().is_empty() {
        combined.push_str("\n[stderr]\n");
        combined.push_str(&errors);
    }
    Ok(combined)
}

fn udp_version(host: &str, port: i32) -> Result<(String, String), String> {
    let args = vec![
        "-Pn".to_string(),
        "-n".to_string(),
        "-sU".to_string(),
        format!("-p{port}"),
        "-sV".to_string(),
        "--version-light".to_string(),
        "--max-retries".to_string(),
        "1".to_string(),
        host.to_string(),
    ];
    let command = format!("nmap -Pn -n -sU -p{port} -sV --version-light --max-retries 1 {host}");
    let output = run_command("nmap", &args, Duration::from_secs(60))?;
    Ok((command, output))
}

fn nmap_version(host: &str, port: i32) -> Result<(String, String), String> {
    let args = vec![
        "-Pn".to_string(),
        "-n".to_string(),
        format!("-p{port}"),
        "-sV".to_string(),
        "--version-light".to_string(),
        host.to_string(),
    ];
    let command = format!("nmap -Pn -n -p{port} -sV --version-light {host}");
    let output = run_command("nmap", &args, Duration::from_secs(60))?;
    Ok((command, output))
}

fn run_tool(
    tool: &crate::knowledge::Tool,
    host: &str,
    port: i32,
) -> Result<(String, String), String> {
    match tool.kind.as_str() {
        "nmap-script" if !tool.script.is_empty() => nmap_script(host, port, &tool.script),
        "nmap-service" => nmap_version(host, port),
        "tcp-banner" => tcp_probe(host, port, None),
        "tcp-probe" => tcp_probe(
            host,
            port,
            if tool.payload.is_empty() {
                None
            } else {
                Some(tool.payload.as_str())
            },
        ),
        "udp-ntp" => udp_ntp(host, port),
        "udp-snmp" => udp_snmp(
            host,
            port,
            if tool.payload.is_empty() {
                "public"
            } else {
                &tool.payload
            },
        ),
        "http-get" => {
            let scheme = if tool.scheme.is_empty() || tool.scheme == "auto" {
                if [443, 5986, 8443, 9443, 10443].contains(&port) {
                    "https"
                } else {
                    "http"
                }
            } else {
                tool.scheme.as_str()
            };
            let path = if tool.path.is_empty() {
                "/"
            } else {
                &tool.path
            };
            http_get(host, port, scheme, path)
        }
        "openssl" => {
            let args = vec![
                "s_client".to_string(),
                "-connect".to_string(),
                format!("{host}:{port}"),
                "-servername".to_string(),
                host.to_string(),
                "-brief".to_string(),
            ];
            let command =
                format!("openssl s_client -connect {host}:{port} -servername {host} -brief");
            let output = run_command("openssl", &args, Duration::from_secs(20))?;
            Ok((command, output))
        }
        "smbclient" => {
            let args = vec![
                "-L".to_string(),
                format!("//{host}"),
                "-N".to_string(),
                "-p".to_string(),
                port.to_string(),
            ];
            let command = format!("smbclient -L //{host} -N -p {port}");
            let output = run_command("smbclient", &args, Duration::from_secs(30))?;
            Ok((command, output))
        }
        "smb-evidence" => smb_evidence(host, port),
        "impacket-rpcdump" => {
            let args = vec![host.to_string()];
            let command = format!("impacket-rpcdump {host}");
            let output = run_command("impacket-rpcdump", &args, Duration::from_secs(60))?;
            Ok((command, output))
        }
        "showmount" => showmount(host),
        other => Err(format!("unsupported tool kind {other}")),
    }
}

/// The catalog can give a check an ordered tool list. The first command that
/// produces output wins; a failed primary silently falls through to the next
/// safe alternative. `None` means this check has no catalog tool list and the
/// built-in dispatch should be used.
fn run_catalog_tools(
    check_id: &str,
    host: &str,
    port: i32,
) -> Option<Result<(String, String), String>> {
    let catalog = crate::knowledge::load();
    let approach = catalog.rows.iter().find(|row| {
        row.id == check_id || row.legacy_id == check_id || row.interpreter == check_id
    })?;
    if approach.tools.is_empty() {
        return None;
    }
    let mut last_error = "no tool produced output".to_string();
    for tool in &approach.tools {
        match run_tool(tool, host, port) {
            Ok((command, output)) if !output.trim().is_empty() => {
                return Some(Ok((command, output)));
            }
            Ok(_) => last_error = format!("{} produced no output", tool.kind),
            Err(error) => last_error = error,
        }
    }
    Some(Err(last_error))
}

fn nmap_safe(host: &str, port: i32) -> Result<(String, String), String> {
    let args = vec![
        "-Pn".to_string(),
        "-n".to_string(),
        format!("-p{port}"),
        "-sV".to_string(),
        "--script".to_string(),
        "safe and not broadcast and not external".to_string(),
        "--script-timeout".to_string(),
        "20s".to_string(),
        host.to_string(),
    ];
    let command = format!(
        "nmap -Pn -n -p{port} -sV --script \"safe and not broadcast and not external\" --script-timeout 20s {host}"
    );
    let output = run_command("nmap", &args, Duration::from_secs(120))?;
    Ok((command, output))
}

fn unidentified_probe(host: &str, port: i32) -> Result<(String, String), String> {
    let mut commands = Vec::new();
    let mut output = String::new();
    let mut collect =
        |label: &str, result: Result<(String, String), String>, commands: &mut Vec<String>| {
            match result {
                Ok((command, text)) => {
                    commands.push(command);
                    output.push_str(&format!("\n[{label}]\n{text}\n"));
                }
                Err(error) => output.push_str(&format!("\n[{label}] {error}\n")),
            }
        };
    collect("tcp-banner", tcp_probe(host, port, None), &mut commands);
    collect("http", http_get(host, port, "http", "/"), &mut commands);
    collect("https", http_get(host, port, "https", "/"), &mut commands);
    let args = vec![
        "s_client".to_string(),
        "-connect".to_string(),
        format!("{host}:{port}"),
        "-servername".to_string(),
        host.to_string(),
        "-brief".to_string(),
    ];
    commands.push(format!(
        "openssl s_client -connect {host}:{port} -servername {host} -brief"
    ));
    match run_command("openssl", &args, Duration::from_secs(15)) {
        Ok(text) => output.push_str(&format!("\n[tls]\n{text}\n")),
        Err(error) => output.push_str(&format!("\n[tls] {error}\n")),
    }
    Ok((commands.join("; "), output))
}

fn udp_ntp(host: &str, port: i32) -> Result<(String, String), String> {
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| "target is not an IPv4 address".to_string())?;
    if !(1..=65535).contains(&port) {
        return Err("invalid port".to_string());
    }
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| error.to_string())?;
    socket
        .connect(SocketAddr::from((ip, port as u16)))
        .map_err(|error| error.to_string())?;
    let mut request = [0u8; 48];
    request[0] = 0x1b;
    socket.send(&request).map_err(|error| error.to_string())?;
    let mut buffer = [0u8; 512];
    let read = socket
        .recv(&mut buffer)
        .map_err(|error| format!("NTP {host}:{port} timed out or failed: {error}"))?;
    if read < 48 {
        return Err(format!("NTP {host}:{port}: short response ({read} bytes)"));
    }
    let version = (buffer[0] >> 3) & 0x07;
    let mode = buffer[0] & 0x07;
    let stratum = buffer[1];
    let refid = &buffer[12..16];
    let command = format!("udp ntp client {host}:{port}");
    let output = format!(
        "NTP v{version} mode={mode} stratum={stratum} refid={:02x?} bytes={read}",
        refid
    );
    Ok((command, output))
}

fn udp_snmp(host: &str, port: i32, community: &str) -> Result<(String, String), String> {
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| "target is not an IPv4 address".to_string())?;
    if !(1..=65535).contains(&port) {
        return Err("invalid port".to_string());
    }
    let community = if community.is_empty() {
        "public"
    } else {
        community
    };
    if community.len() > 120 {
        return Err("SNMP community is too long".to_string());
    }
    let oid: [u8; 8] = [0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let mut oid_tlv = vec![0x06, oid.len() as u8];
    oid_tlv.extend_from_slice(&oid);
    let mut varbind_inner = oid_tlv;
    varbind_inner.extend_from_slice(&[0x05, 0x00]);
    let mut varbind = vec![0x30, varbind_inner.len() as u8];
    varbind.extend(varbind_inner);
    let mut varbind_list = vec![0x30, varbind.len() as u8];
    varbind_list.extend(varbind);
    let mut pdu_inner = vec![
        0x02, 0x04, 0x01, 0x02, 0x03, 0x04, // request-id
        0x02, 0x01, 0x00, // error-status
        0x02, 0x01, 0x00, // error-index
    ];
    pdu_inner.extend(varbind_list);
    let mut pdu = vec![0xa0, pdu_inner.len() as u8];
    pdu.extend(pdu_inner);
    let mut message_inner = vec![0x02, 0x01, 0x01];
    message_inner.extend_from_slice(&[0x04, community.len() as u8]);
    message_inner.extend_from_slice(community.as_bytes());
    message_inner.extend(pdu);
    let mut message = vec![0x30, message_inner.len() as u8];
    message.extend(message_inner);

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| error.to_string())?;
    socket
        .connect(SocketAddr::from((ip, port as u16)))
        .map_err(|error| error.to_string())?;
    socket.send(&message).map_err(|error| error.to_string())?;
    let mut buffer = [0u8; 2048];
    let read = socket
        .recv(&mut buffer)
        .map_err(|error| format!("SNMP {host}:{port} timed out or failed: {error}"))?;
    let needle = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let mut sys_descr = String::new();
    if let Some(at) = buffer[..read]
        .windows(needle.len())
        .position(|window| window == needle)
    {
        let mut index = at + needle.len();
        if index + 2 <= read && buffer[index] == 0x04 {
            let length = buffer[index + 1] as usize;
            index += 2;
            if index + length <= read {
                sys_descr = String::from_utf8_lossy(&buffer[index..index + length]).to_string();
            }
        }
    }
    let command = format!("udp snmpget v2c community={community} {host}:{port} 1.3.6.1.2.1.1.1.0");
    let output = format!("SNMP v2c response bytes={read} sysDescr={sys_descr:?}");
    Ok((command, output))
}

fn udp_safe(host: &str, port: i32) -> Result<(String, String), String> {
    let args = vec![
        "-Pn".to_string(),
        "-n".to_string(),
        "-sU".to_string(),
        format!("-p{port}"),
        "-sV".to_string(),
        "--script".to_string(),
        "safe and not broadcast and not external".to_string(),
        "--script-timeout".to_string(),
        "20s".to_string(),
        host.to_string(),
    ];
    let command = format!(
        "nmap -Pn -n -sU -p{port} -sV --script \"safe and not broadcast and not external\" --script-timeout 20s {host}"
    );
    let output = run_command("nmap", &args, Duration::from_secs(120))?;
    Ok((command, output))
}

fn smb_evidence(host: &str, port: i32) -> Result<(String, String), String> {
    let scripts = "smb-protocols,smb2-security-mode,smb2-capabilities,smb2-time,smb-enum-shares,smb-os-discovery,smb-security-mode";
    let (nmap_command, nmap_output) = nmap_script(host, port, scripts)?;
    let args = vec![
        "-L".to_string(),
        format!("//{host}"),
        "-N".to_string(),
        "-p".to_string(),
        port.to_string(),
    ];
    let smb_command = format!("smbclient -L //{host} -N -p {port}");
    let smb_output = run_command("smbclient", &args, Duration::from_secs(30)).unwrap_or_default();
    let ipc_args = vec![
        format!("//{host}/IPC$"),
        "-N".to_string(),
        "-p".to_string(),
        port.to_string(),
        "-c".to_string(),
        "ls".to_string(),
    ];
    let ipc_command = format!("smbclient //{host}/IPC$ -N -p {port} -c \"ls\"");
    let ipc_output =
        run_command("smbclient", &ipc_args, Duration::from_secs(30)).unwrap_or_default();
    Ok((
        format!("{nmap_command}; {smb_command}; {ipc_command}"),
        format!("{nmap_output}\n[smbclient -L]\n{smb_output}\n[smbclient IPC$]\n{ipc_output}"),
    ))
}

fn nmap_script(host: &str, port: i32, script: &str) -> Result<(String, String), String> {
    let args = vec![
        "-Pn".to_string(),
        "-n".to_string(),
        format!("-p{port}"),
        "--script".to_string(),
        script.to_string(),
        host.to_string(),
    ];
    let command = format!("nmap -Pn -n -p{port} --script {script} {host}");
    let output = run_command("nmap", &args, Duration::from_secs(90))?;
    Ok((command, output))
}

fn http_get(host: &str, port: i32, scheme: &str, path: &str) -> Result<(String, String), String> {
    let url = format!("{scheme}://{host}:{port}{path}");
    let args: Vec<String> = [
        "-k",
        "-sS",
        "--max-time",
        "12",
        "--connect-timeout",
        "5",
        "-D",
        "-",
        "-o",
        "-",
        url.as_str(),
    ]
    .iter()
    .map(|arg| (*arg).to_string())
    .collect();
    let command = format!("curl -k -sS --max-time 12 -D - -o - {url}");
    let output = run_command("curl", &args, Duration::from_secs(20))?;
    Ok((command, output))
}

fn showmount(host: &str) -> Result<(String, String), String> {
    let args = vec!["-e".to_string(), host.to_string()];
    let command = format!("showmount -e {host}");
    let output = run_command("showmount", &args, Duration::from_secs(20))?;
    Ok((command, output))
}

fn tcp_probe(host: &str, port: i32, payload: Option<&str>) -> Result<(String, String), String> {
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| "target is not an IPv4 address".to_string())?;
    if !(1..=65535).contains(&port) {
        return Err("invalid port".to_string());
    }
    let addr = SocketAddr::from((ip, port as u16));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|error| format!("connect {host}:{port}: {error}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let command = match payload {
        Some(payload) => {
            stream
                .write_all(payload.as_bytes())
                .map_err(|error| format!("write {host}:{port}: {error}"))?;
            format!("tcp {host}:{port} <- {:?}", payload)
        }
        None => format!("tcp {host}:{port} (read-only banner)"),
    };
    let mut out = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                out.extend_from_slice(&buffer[..read]);
                if out.len() >= 16_384 {
                    break;
                }
            }
            Err(error) => {
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut
                {
                    break;
                }
                if out.is_empty() {
                    return Err(format!("read {host}:{port}: {error}"));
                }
                break;
            }
        }
    }
    Ok((command, String::from_utf8_lossy(&out).into_owned()))
}

fn run_action(check_id: &str, host: &str, port: i32) -> Result<(String, String), String> {
    if let Some(result) = run_catalog_tools(check_id, host, port) {
        return result;
    }
    match check_id {
        "service-exposed" => nmap_safe(host, port),
        "deep-vuln" => nmap_safe(host, port),
        "unidentified-probe" => unidentified_probe(host, port),
        "http-headers" => http_get(host, port, "http", "/"),
        "tls-cert" => tls_cert(host, port),
        "udp-vuln" => udp_safe(host, port),
        "ntp-info" => udp_ntp(host, port),
        "snmp-info" => udp_snmp(host, port, "public"),
        "service-connect" => tcp_probe(host, port, None),
        "dynamic-service" => nmap_version(host, port),
        "deep-service" => nmap_version(host, port),
        "deep-discovery" => deep_discovery(host),
        "udp-service" => udp_version(host, port),
        _ => Err(format!("no catalog tools registered for {check_id}")),
    }
}

/// One TLS handshake that reports the peer certificate.
///
/// The SNI name is the host's own name when it has one, so a vhost certificate
/// is the one the server would actually present. `read-only` is the point:
/// this only reads the handshake and the certificate.
fn tls_cert(host: &str, port: i32) -> Result<(String, String), String> {
    let servername = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        "localhost"
    } else {
        host
    };
    let args = vec![
        "s_client".to_string(),
        "-connect".to_string(),
        format!("{host}:{port}"),
        "-servername".to_string(),
        servername.to_string(),
        "-showcerts".to_string(),
    ];
    let command =
        format!("openssl s_client -connect {host}:{port} -servername {servername} -showcerts");
    let output = run_command("openssl", &args, Duration::from_secs(15))?;
    Ok((command, output))
}

fn check_view(check: &EngagementCheck) -> Value {
    json!({
        "id": check.id,
        "hypothesis_id": check.hypothesis_id,
        "host": check.host,
        "action": check.action,
        "class": check.class,
        "status": check.status,
        "command": check.command,
        "output": clip(&check.output, 3000),
        "parsed": check.parsed,
        "error": check.error,
        "actor": check.actor,
        "authorization": check.authorization,
        "started_at": check.started_at,
        "finished_at": check.finished_at,
    })
}

fn audit_view(event: &AuditEvent) -> Value {
    json!({
        "id": event.id,
        "kind": event.kind,
        "actor": event.actor,
        "detail": serde_json::from_str::<Value>(&event.detail_json).unwrap_or(Value::Null),
        "created_at": event.created_at,
    })
}

fn is_observation_finding(finding: &EngagementFinding) -> bool {
    finding.kind == "observation"
        || (finding.kind.is_empty()
            && finding_kind(&finding.title, &finding.severity) == "observation")
}

fn finding_endpoint(finding: &EngagementFinding) -> String {
    if finding.port > 0 {
        format!(
            "{}:{}/{}",
            finding.host,
            finding.port,
            if finding.proto.is_empty() {
                "tcp"
            } else {
                &finding.proto
            }
        )
    } else {
        finding.host.clone()
    }
}

fn finding_kind(title: &str, severity: &str) -> &'static str {
    if severity == "info"
        || matches!(
            title,
            "Deep-discovered endpoint identified"
                | "Dynamic endpoint identified"
                | "Deep discovery found open endpoints"
        )
    {
        "observation"
    } else {
        "finding"
    }
}

fn finding_view(finding: &EngagementFinding) -> Value {
    json!({
        "id": finding.id,
        "hypothesis_id": finding.hypothesis_id,
        "host": finding.host,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "kind": finding.kind,
        "port": finding.port,
        "proto": finding.proto,
        "service": finding.service,
        "check_id": finding.check_id,
        "confidence": finding.confidence,
        "summary": finding.summary,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "created_at": finding.created_at,
        "updated_at": finding.updated_at,
    })
}

/// `POST /api/m/netvapt/engagements/{id}/hypotheses/{hypothesis}/run` - run one
/// safe, read-only check. Active checks never run without an authorisation and a
/// non-excluded host in the engagement's evidence.
pub fn run_check(store: Option<&Store>, engagement_id: &str, hypothesis_id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let engagement = match store.get_engagement(engagement_id) {
        Ok(Some(engagement)) => engagement,
        Ok(None) => return Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    if engagement.authorization.trim().is_empty() {
        return Response::json(
            403,
            json!({ "error": "record the engagement authorization before running checks" }),
        );
    }
    let hypotheses = match store.hypotheses(engagement_id) {
        Ok(hypotheses) => hypotheses,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let Some(hypothesis) = hypotheses
        .iter()
        .find(|row| row.id == hypothesis_id)
        .cloned()
    else {
        return Response::json(404, json!({ "error": "hypothesis not found" }));
    };
    if hypothesis.check_class != "safe" || hypothesis.check_id.is_empty() {
        let reason = match hypothesis.check_class.as_str() {
            "state_changing" => {
                "this check changes state; run it manually and use the documented rollback"
            }
            "queued" => "this check is recorded in the knowledge pack but is not implemented yet",
            "out_of_scope" => "this check is excluded by the knowledge pack",
            "version" => "this is a version lead; confirm the build and patch level manually",
            "passive" => "this check is evaluated from collected evidence, not run as a command",
            _ => "this hypothesis has no safe, implemented check",
        };
        return Response::json(
            403,
            json!({ "error": reason, "check_class": hypothesis.check_class }),
        );
    }
    let hosts = match collect_evidence(store, &engagement) {
        Ok(hosts) => hosts,
        Err(error) => return Response::json(500, json!({ "error": error })),
    };
    if !hosts
        .iter()
        .any(|host| host.ip == hypothesis.host && !host.excluded)
    {
        return Response::json(
            400,
            json!({ "error": "target is not an in-scope host of this engagement" }),
        );
    }
    // The recorded scope is the operator's explicit list of what may be
    // touched; the discovery run's CIDR only fills in when no scope was set.
    let scope = crate::vapt_scope::load_scope(&engagement.scope_json);
    if !crate::vapt_scope::ip_in_scope(&scope, &engagement.cidr, &hypothesis.host) {
        let _ = store.record_audit_event(&crate::vapt_scope::refusal_event(
            engagement_id,
            &hypothesis,
            "target is outside the engagement scope",
        ));
        return Response::json(
            403,
            json!({
                "error": "target is outside the engagement scope",
                "host": hypothesis.host,
            }),
        );
    }
    // The actor is recorded, not authenticated: the server has no identity, so
    // the authorization text is the only thing being gated here.
    let actor = crate::vapt_scope::DEFAULT_ACTOR.to_string();
    let authorization = engagement.authorization.clone();

    let started_at = now_rfc3339_nano();
    let _ = store.set_hypothesis_check(&hypothesis.id, "running", "");
    let action = match run_action(
        &hypothesis.check_id,
        &hypothesis.host,
        hypothesis.port as i32,
    ) {
        Ok(result) => result,
        Err(error) => {
            let finished_at = now_rfc3339_nano();
            if error.to_ascii_lowercase().contains("timed out") {
                let result = json!({
                    "verdict": "inconclusive",
                    "title": String::new(),
                    "summary": "The check timed out before returning evidence; treat the endpoint as opaque, not clean.",
                    "severity": "info",
                    "evidence": error,
                    "remediation": String::new(),
                    "details": Value::Null,
                });
                let result_text = result.to_string();
                let check = EngagementCheck {
                    id: new_id("chk"),
                    engagement_id: engagement_id.to_string(),
                    hypothesis_id: hypothesis.id.clone(),
                    host: hypothesis.host.clone(),
                    action: hypothesis.check_id.clone(),
                    class: "safe".to_string(),
                    status: "done".to_string(),
                    command: hypothesis.check_action.clone(),
                    output: String::new(),
                    parsed: result_text.clone(),
                    error: error.clone(),
                    actor: actor.clone(),
                    authorization: authorization.clone(),
                    started_at,
                    finished_at,
                };
                let _ = store.add_engagement_check(&check);
                let _ = store.record_audit_event(&crate::vapt_scope::executed_event(
                    engagement_id,
                    &check,
                    "inconclusive",
                ));
                let _ = store.set_hypothesis_check(&hypothesis.id, "done", &result_text);
                let _ = store.set_hypothesis_status(&hypothesis.id, "proposed");
                let refreshed = store
                    .hypotheses(engagement_id)
                    .ok()
                    .and_then(|rows| rows.into_iter().find(|row| row.id == hypothesis.id));
                return Response::json(
                    200,
                    json!({
                        "check": check_view(&check),
                        "finding": Value::Null,
                        "hypothesis": refreshed.as_ref().map(hypothesis_view),
                    }),
                );
            }
            let parsed = json!({ "error": error }).to_string();
            let check = EngagementCheck {
                id: new_id("chk"),
                engagement_id: engagement_id.to_string(),
                hypothesis_id: hypothesis.id.clone(),
                host: hypothesis.host.clone(),
                action: hypothesis.check_id.clone(),
                class: "safe".to_string(),
                status: "error".to_string(),
                command: String::new(),
                output: String::new(),
                parsed,
                error: error.clone(),
                actor: actor.clone(),
                authorization: authorization.clone(),
                started_at,
                finished_at,
            };
            let _ = store.add_engagement_check(&check);
            let _ = store.record_audit_event(&crate::vapt_scope::executed_event(
                engagement_id,
                &check,
                "error",
            ));
            let _ = store.set_hypothesis_check(
                &hypothesis.id,
                "error",
                &json!({ "error": error }).to_string(),
            );
            return Response::json(502, json!({ "error": error, "check": check_view(&check) }));
        }
    };
    let (command, output) = action;
    let finished_at = now_rfc3339_nano();
    let outcome = if hypothesis.check_id == "smb-readonly" {
        interpret_smb(&hypothesis.claim, &output)
    } else {
        interpret(&hypothesis.check_id, hypothesis.port as i32, &output)
    };
    let service_hint = outcome.details["service_hint"].as_str().unwrap_or("");
    if !service_hint.is_empty() && service_hint != hypothesis.service {
        let _ = store.refresh_hypothesis_meta(
            engagement_id,
            &hypothesis.host,
            &hypothesis.fingerprint,
            hypothesis.port,
            &hypothesis.proto,
            service_hint,
            &hypothesis.check_id,
            &hypothesis.check_class,
            &hypothesis.check_action,
        );
    }
    let result = json!({
        "verdict": outcome.verdict,
        "title": outcome.title,
        "summary": outcome.summary,
        "severity": outcome.severity,
        "evidence": outcome.evidence,
        "remediation": outcome.remediation,
        "details": outcome.details,
    });
    let result_text = result.to_string();
    let check = EngagementCheck {
        id: new_id("chk"),
        engagement_id: engagement_id.to_string(),
        hypothesis_id: hypothesis.id.clone(),
        host: hypothesis.host.clone(),
        action: hypothesis.check_id.clone(),
        class: "safe".to_string(),
        status: "done".to_string(),
        command,
        output: clip(&output, 16_000),
        parsed: result_text.clone(),
        error: String::new(),
        actor,
        authorization,
        started_at,
        finished_at,
    };
    let _ = store.add_engagement_check(&check);
    let _ = store.record_audit_event(&crate::vapt_scope::executed_event(
        engagement_id,
        &check,
        &outcome.verdict,
    ));
    let _ = store.set_hypothesis_check(&hypothesis.id, "done", &result_text);

    let mut finding: Option<EngagementFinding> = None;
    match outcome.verdict.as_str() {
        "confirmed" => {
            let _ = store.set_hypothesis_status(&hypothesis.id, "confirmed");
            let stamp = now_rfc3339_nano();
            let row = EngagementFinding {
                id: new_id("find"),
                engagement_id: engagement_id.to_string(),
                hypothesis_id: hypothesis.id.clone(),
                host: hypothesis.host.clone(),
                title: outcome.title.clone(),
                severity: outcome.severity.clone(),
                status: "open".to_string(),
                kind: finding_kind(&outcome.title, &outcome.severity).to_string(),
                port: hypothesis.port,
                proto: if hypothesis.proto.is_empty() {
                    "tcp".to_string()
                } else {
                    hypothesis.proto.clone()
                },
                service: if service_hint.is_empty() {
                    hypothesis.service.clone()
                } else {
                    service_hint.to_string()
                },
                check_id: hypothesis.check_id.clone(),
                confidence: hypothesis.confidence.clone(),
                summary: outcome.summary.clone(),
                evidence: outcome.evidence.clone(),
                remediation: outcome.remediation.clone(),
                created_at: stamp.clone(),
                updated_at: stamp,
            };
            let _ = store.upsert_finding(&row);
            finding = Some(row);
        }
        "negative" => {
            let _ = store.set_hypothesis_status(&hypothesis.id, "dismissed");
            // A retest that no longer reproduces closes the finding.
            let _ =
                store.resolve_findings_for_hypothesis(engagement_id, &hypothesis.id, "resolved");
        }
        _ => {
            let _ = store.set_hypothesis_status(&hypothesis.id, "proposed");
        }
    }

    let refreshed = store
        .hypotheses(engagement_id)
        .ok()
        .and_then(|rows| rows.into_iter().find(|row| row.id == hypothesis.id));
    Response::json(
        200,
        json!({
            "check": check_view(&check),
            "finding": finding.as_ref().map(finding_view),
            "hypothesis": refreshed.as_ref().map(hypothesis_view),
        }),
    )
}

/// `POST /api/m/netvapt/engagements/{id}/assess` - apply the false-positive
/// gate to every hypothesis, then run every safe, unchecked check and record
/// the confirmations as findings. Manual and version rows are left untouched
/// unless the evidence no longer supports them.
fn deep_discovery(host: &str) -> Result<(String, String), String> {
    let tcp_args = vec![
        "-Pn".to_string(),
        "-n".to_string(),
        "-p-".to_string(),
        "-sV".to_string(),
        "--version-light".to_string(),
        "--max-retries".to_string(),
        "1".to_string(),
        "--max-rate".to_string(),
        "1000".to_string(),
        "-oG".to_string(),
        "-".to_string(),
        host.to_string(),
    ];
    let tcp_command =
        format!("nmap -Pn -n -p- -sV --version-light --max-retries 1 --max-rate 1000 -oG - {host}");
    let tcp_output = run_command("nmap", &tcp_args, Duration::from_secs(300))?;
    let udp_args = vec![
        "-Pn".to_string(),
        "-n".to_string(),
        "-sU".to_string(),
        "--top-ports".to_string(),
        "100".to_string(),
        "-sV".to_string(),
        "--version-light".to_string(),
        "--max-retries".to_string(),
        "1".to_string(),
        "--max-rate".to_string(),
        "300".to_string(),
        "--host-timeout".to_string(),
        "120s".to_string(),
        "-oG".to_string(),
        "-".to_string(),
        host.to_string(),
    ];
    let udp_command = format!(
        "nmap -Pn -n -sU --top-ports 100 -sV --version-light --max-retries 1 --max-rate 300 --host-timeout 120s -oG - {host}"
    );
    let udp_output = run_command("nmap", &udp_args, Duration::from_secs(180)).unwrap_or_default();
    Ok((
        format!("{tcp_command}; {udp_command}"),
        format!("{tcp_output}\n[udp]\n{udp_output}"),
    ))
}

fn parse_deep_ports(output: &str) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut ports = Vec::new();
    for line in output.lines() {
        let Some(field) = line.split("Ports:").nth(1) else {
            continue;
        };
        let field = field.split('\t').next().unwrap_or(field);
        for entry in field.split(',') {
            let fields: Vec<&str> = entry.trim().split('/').collect();
            if fields.len() < 3 || !matches!(fields[1], "open" | "open|filtered") {
                continue;
            }
            let Ok(port) = fields[0].parse::<u16>() else {
                continue;
            };
            let proto = fields[2];
            if proto != "tcp" && proto != "udp" {
                continue;
            }
            if !seen.insert((port, proto.to_string())) {
                continue;
            }
            let service = fields.get(4).copied().unwrap_or("").trim();
            ports.push(json!({
                "port": port,
                "proto": proto,
                "state": fields[1],
                "service": service,
            }));
        }
    }
    ports
}

fn add_deep_hypotheses(
    store: &Store,
    engagement: &Engagement,
    host: &str,
    details: &Value,
) -> Result<(), String> {
    let Some(ports) = details["open_ports"].as_array() else {
        return Ok(());
    };
    let existing = store
        .hypotheses(&engagement.id)
        .map_err(|error| error.to_string())?;
    for value in ports.iter().take(128) {
        let Some(port) = value["port"].as_u64() else {
            continue;
        };
        if !(1..=65535).contains(&port) {
            continue;
        }
        let port = port as i64;
        let proto = value["proto"].as_str().unwrap_or("tcp");
        let service = value["service"].as_str().unwrap_or("").trim();
        let state = value["state"].as_str().unwrap_or("open");
        let check_id = if proto == "udp" {
            "udp-service"
        } else {
            "deep-service"
        };
        if existing
            .iter()
            .any(|row| row.host == host && row.port == port && row.check_id == check_id)
        {
            continue;
        }
        let service_label = format!(
            "{}/{}",
            proto,
            if service.is_empty() {
                "unknown"
            } else {
                service
            }
        );
        let check_action = if proto == "udp" {
            format!("nmap -Pn -n -sU -p{port} -sV --version-light {host}")
        } else {
            format!("nmap -Pn -p{port} -sV --version-light {host}")
        };
        let fp = fingerprint(port as i32, check_id, &service_label, "");
        let stamp = now_rfc3339_nano();
        let filtered = state != "open";
        let check_result = if filtered {
            json!({
                "verdict": "inconclusive",
                "summary": format!("{proto} endpoint is {state}; no response to distinguish open from filtered."),
                "evidence": "",
            })
            .to_string()
        } else {
            String::new()
        };
        let hypothesis = Hypothesis {
            id: new_id("hyp"),
            engagement_id: engagement.id.clone(),
            host: host.to_string(),
            claim: format!("{proto} {service} on {host}:{port} needs validation"),
            rationale:
                "A deep discovery sweep found this endpoint; validate it with a read-only probe."
                    .to_string(),
            confidence: "medium".to_string(),
            severity: "info".to_string(),
            status: "proposed".to_string(),
            fingerprint: fp.clone(),
            check_action: check_action.clone(),
            created_at: stamp.clone(),
            updated_at: stamp,
            port,
            proto: proto.to_string(),
            service: service_label.clone(),
            check_id: check_id.to_string(),
            check_class: "safe".to_string(),
            check_status: if filtered {
                "done".to_string()
            } else {
                "none".to_string()
            },
            check_result,
        };
        store
            .add_hypothesis(&hypothesis)
            .map_err(|error| error.to_string())?;
        store
            .refresh_hypothesis_meta(
                &engagement.id,
                host,
                &fp,
                port,
                proto,
                &service_label,
                check_id,
                "safe",
                &check_action,
            )
            .map_err(|error| error.to_string())?;
        if proto == "tcp" && (service.is_empty() || service == "unknown") {
            let has_named_safe = existing.iter().any(|row| {
                row.host == host
                    && row.port == port
                    && row.check_class == "safe"
                    && row.check_id != "deep-service"
                    && row.check_id != "service-exposed"
            });
            if !has_named_safe {
                let vuln_id = "deep-vuln";
                if existing
                    .iter()
                    .any(|row| row.host == host && row.port == port && row.check_id == vuln_id)
                {
                    continue;
                }
                let vuln_action =
                    format!("nmap -Pn -n -p{port} -sV --script \"safe and not broadcast and not external\" {host}");
                let vuln_fp = fingerprint(port as i32, vuln_id, &service_label, "");
                let vuln_stamp = now_rfc3339_nano();
                let vuln = Hypothesis {
                    id: new_id("hyp"),
                    engagement_id: engagement.id.clone(),
                    host: host.to_string(),
                    claim: format!("Unknown TCP service on {host}:{port} needs a safe NSE baseline"),
                    rationale: "Deep discovery found an unnamed listener; run the safe NSE set before calling it clean.".to_string(),
                    confidence: "medium".to_string(),
                    severity: "medium".to_string(),
                    status: "proposed".to_string(),
                    fingerprint: vuln_fp.clone(),
                    check_action: vuln_action.clone(),
                    created_at: vuln_stamp.clone(),
                    updated_at: vuln_stamp,
                    port,
                    proto: "tcp".to_string(),
                    service: service_label.clone(),
                    check_id: vuln_id.to_string(),
                    check_class: "safe".to_string(),
                    check_status: "none".to_string(),
                    check_result: String::new(),
                };
                store
                    .add_hypothesis(&vuln)
                    .map_err(|error| error.to_string())?;
                store
                    .refresh_hypothesis_meta(
                        &engagement.id,
                        host,
                        &vuln_fp,
                        port,
                        "tcp",
                        &service_label,
                        vuln_id,
                        "safe",
                        &vuln_action,
                    )
                    .map_err(|error| error.to_string())?;
            }
        }
    }
    // The deep-service row above can already exist for a port. That must not
    // suppress the safe NSE baseline: run this pass independently so an
    // unnamed listener is never left at "version only".
    for value in ports.iter().take(128) {
        let Some(port) = value["port"].as_u64() else {
            continue;
        };
        if !(1..=65535).contains(&port) {
            continue;
        }
        let port = port as i64;
        if value["proto"].as_str().unwrap_or("tcp") != "tcp" {
            continue;
        }
        let service = value["service"].as_str().unwrap_or("").trim();
        if !service.is_empty() && service != "unknown" {
            continue;
        }
        if existing.iter().any(|row| {
            row.host == host
                && row.port == port
                && row.check_class == "safe"
                && row.check_id != "deep-service"
                && row.check_id != "service-exposed"
        }) || existing
            .iter()
            .any(|row| row.host == host && row.port == port && row.check_id == "deep-vuln")
        {
            continue;
        }
        let service_label = format!(
            "tcp/{}",
            if service.is_empty() {
                "unknown"
            } else {
                service
            }
        );
        let vuln_action = format!(
            "nmap -Pn -n -p{port} -sV --script \"safe and not broadcast and not external\" {host}"
        );
        let vuln_fp = fingerprint(port as i32, "deep-vuln", &service_label, "");
        let vuln_stamp = now_rfc3339_nano();
        let vuln = Hypothesis {
            id: new_id("hyp"),
            engagement_id: engagement.id.clone(),
            host: host.to_string(),
            claim: format!("Unknown TCP service on {host}:{port} needs a safe NSE baseline"),
            rationale: "Deep discovery found an unnamed listener; run the safe NSE set before calling it clean.".to_string(),
            confidence: "medium".to_string(),
            severity: "medium".to_string(),
            status: "proposed".to_string(),
            fingerprint: vuln_fp.clone(),
            check_action: vuln_action.clone(),
            created_at: vuln_stamp.clone(),
            updated_at: vuln_stamp,
            port,
            proto: "tcp".to_string(),
            service: service_label.clone(),
            check_id: "deep-vuln".to_string(),
            check_class: "safe".to_string(),
            check_status: "none".to_string(),
            check_result: String::new(),
        };
        store
            .add_hypothesis(&vuln)
            .map_err(|error| error.to_string())?;
        store
            .refresh_hypothesis_meta(
                &engagement.id,
                host,
                &vuln_fp,
                port,
                "tcp",
                &service_label,
                "deep-vuln",
                "safe",
                &vuln_action,
            )
            .map_err(|error| error.to_string())?;
    }
    // UDP open|filtered is not clean. Give each discovered UDP endpoint its
    // own safe NSE pass instead of leaving it at "no response" forever.
    for value in ports.iter().take(128) {
        let Some(port) = value["port"].as_u64() else {
            continue;
        };
        if !(1..=65535).contains(&port) {
            continue;
        }
        let port = port as i64;
        if value["proto"].as_str().unwrap_or("tcp") != "udp" {
            continue;
        }
        if existing
            .iter()
            .any(|row| row.host == host && row.port == port && row.check_id == "udp-vuln")
        {
            continue;
        }
        let service = value["service"].as_str().unwrap_or("").trim();
        let service_label = format!(
            "udp/{}",
            if service.is_empty() {
                "unknown"
            } else {
                service
            }
        );
        let vuln_action = format!(
            "nmap -Pn -n -sU -p{port} -sV --script \"safe and not broadcast and not external\" --script-timeout 20s {host}"
        );
        let vuln_fp = fingerprint(port as i32, "udp-vuln", &service_label, "");
        let vuln_stamp = now_rfc3339_nano();
        let vuln = Hypothesis {
            id: new_id("hyp"),
            engagement_id: engagement.id.clone(),
            host: host.to_string(),
            claim: format!("UDP endpoint on {host}:{port} needs a safe NSE baseline"),
            rationale: "Deep discovery left this UDP endpoint open|filtered; run the safe set before calling it clean.".to_string(),
            confidence: "medium".to_string(),
            severity: "medium".to_string(),
            status: "proposed".to_string(),
            fingerprint: vuln_fp.clone(),
            check_action: vuln_action.clone(),
            created_at: vuln_stamp.clone(),
            updated_at: vuln_stamp,
            port,
            proto: "udp".to_string(),
            service: service_label.clone(),
            check_id: "udp-vuln".to_string(),
            check_class: "safe".to_string(),
            check_status: "done".to_string(),
            check_result: json!({
                "verdict": "inconclusive",
                "summary": "UDP endpoint is open|filtered; safe unicast probes did not respond. Treat it as opaque, not clean.",
                "evidence": "",
            })
            .to_string(),
        };
        store
            .add_hypothesis(&vuln)
            .map_err(|error| error.to_string())?;
        store
            .refresh_hypothesis_meta(
                &engagement.id,
                host,
                &vuln_fp,
                port,
                "udp",
                &service_label,
                "udp-vuln",
                "safe",
                &vuln_action,
            )
            .map_err(|error| error.to_string())?;
    }
    // Protocol-specific UDP methods: a one-packet NTP client request and a
    // read-only SNMPv2c GET with the conventional public community.
    for value in ports.iter().take(128) {
        let Some(port) = value["port"].as_u64() else {
            continue;
        };
        if !(123..=161).contains(&port) {
            continue;
        }
        if value["proto"].as_str().unwrap_or("tcp") != "udp" {
            continue;
        }
        let service = value["service"].as_str().unwrap_or("").trim();
        let (check_id, action, severity) = match service {
            "ntp" => ("ntp-info", format!("udp ntp client {host}:{port}"), "info"),
            "snmp" => (
                "snmp-info",
                format!("udp snmpget v2c -c public {host}:{port} 1.3.6.1.2.1.1.1.0"),
                "medium",
            ),
            _ => continue,
        };
        if existing
            .iter()
            .any(|row| row.host == host && row.port == port as i64 && row.check_id == check_id)
        {
            continue;
        }
        let fp = fingerprint(port as i32, check_id, service, "");
        let stamp = now_rfc3339_nano();
        let hypothesis = Hypothesis {
            id: new_id("hyp"),
            engagement_id: engagement.id.clone(),
            host: host.to_string(),
            claim: format!("UDP {service} on {host}:{port} needs a safe protocol check"),
            rationale:
                "Deep discovery identified this UDP service; use its read-only protocol probe."
                    .to_string(),
            confidence: "medium".to_string(),
            severity: severity.to_string(),
            status: "proposed".to_string(),
            fingerprint: fp.clone(),
            check_action: action.clone(),
            created_at: stamp.clone(),
            updated_at: stamp,
            port: port as i64,
            proto: "udp".to_string(),
            service: service.to_string(),
            check_id: check_id.to_string(),
            check_class: "safe".to_string(),
            check_status: "none".to_string(),
            check_result: String::new(),
        };
        store
            .add_hypothesis(&hypothesis)
            .map_err(|error| error.to_string())?;
        store
            .refresh_hypothesis_meta(
                &engagement.id,
                host,
                &fp,
                port as i64,
                "udp",
                service,
                check_id,
                "safe",
                &action,
            )
            .map_err(|error| error.to_string())?;
    }
    // Unnamed TCP listeners get a short read-only protocol probe before they
    // stay unresolved: banner, HTTP, HTTPS and a TLS handshake.
    for value in ports.iter().take(128) {
        let Some(port) = value["port"].as_u64() else {
            continue;
        };
        if !(1..=65535).contains(&port) {
            continue;
        }
        let port = port as i64;
        if value["proto"].as_str().unwrap_or("tcp") != "tcp" {
            continue;
        }
        if existing
            .iter()
            .any(|row| row.host == host && row.port == port && row.check_id == "dynamic-service")
        {
            continue;
        }
        let service = value["service"].as_str().unwrap_or("").trim();
        if !service.is_empty() && service != "unknown" {
            continue;
        }
        if existing
            .iter()
            .any(|row| row.host == host && row.port == port && row.check_id == "unidentified-probe")
        {
            continue;
        }
        let service_label = format!(
            "tcp/{}",
            if service.is_empty() {
                "unknown"
            } else {
                service
            }
        );
        let action = format!("read-only banner + HTTP/HTTPS + TLS probe on {host}:{port}");
        let fp = fingerprint(port as i32, "unidentified-probe", &service_label, "");
        let stamp = now_rfc3339_nano();
        let hypothesis = Hypothesis {
            id: new_id("hyp"),
            engagement_id: engagement.id.clone(),
            host: host.to_string(),
            claim: format!("Unnamed TCP service on {host}:{port} needs protocol identification"),
            rationale: "The port answered but version detection could not name it; try read-only protocol probes.".to_string(),
            confidence: "medium".to_string(),
            severity: "medium".to_string(),
            status: "proposed".to_string(),
            fingerprint: fp.clone(),
            check_action: action.clone(),
            created_at: stamp.clone(),
            updated_at: stamp,
            port,
            proto: "tcp".to_string(),
            service: service_label.clone(),
            check_id: "unidentified-probe".to_string(),
            check_class: "safe".to_string(),
            check_status: "none".to_string(),
            check_result: String::new(),
        };
        store
            .add_hypothesis(&hypothesis)
            .map_err(|error| error.to_string())?;
        store
            .refresh_hypothesis_meta(
                &engagement.id,
                host,
                &fp,
                port,
                "tcp",
                &service_label,
                "unidentified-probe",
                "safe",
                &action,
            )
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn add_followup_hypotheses(
    store: &Store,
    engagement: &Engagement,
    host: &str,
    port: i64,
    details: &Value,
) -> Result<(), String> {
    let existing = store
        .hypotheses(&engagement.id)
        .map_err(|error| error.to_string())?;
    let mut followups: Vec<(String, i64, String, String, String)> = Vec::new();
    if let Some(service_hint) = details["service_hint"].as_str() {
        if matches!(service_hint, "http" | "spotify") && port > 0 {
            followups.push((
                "http-headers".to_string(),
                port,
                "tcp".to_string(),
                service_hint.to_string(),
                format!("curl -sS -D - -o - http://{host}:{port}/"),
            ));
        }
    }
    if let Some(items) = details["followups"].as_array() {
        for item in items {
            let Some(check_id) = item["check_id"].as_str() else {
                continue;
            };
            let Some(port) = item["port"].as_u64() else {
                continue;
            };
            if !(1..=65535).contains(&port) {
                continue;
            }
            let service = item["service"].as_str().unwrap_or("").to_string();
            let proto = item["proto"].as_str().unwrap_or("tcp").to_string();
            let action = item["action"].as_str().unwrap_or("").to_string();
            followups.push((check_id.to_string(), port as i64, proto, service, action));
        }
    }
    for (check_id, port, proto, service, action) in followups {
        if existing
            .iter()
            .any(|row| row.host == host && row.port == port && row.check_id == check_id)
        {
            continue;
        }
        let action = if action.is_empty() {
            match check_id.as_str() {
                "http-headers" => format!("curl -sS -D - -o - http://{host}:{port}/"),
                _ => String::new(),
            }
        } else {
            action
        };
        if action.is_empty() {
            continue;
        }
        let service_label = if service.is_empty() {
            "unknown".to_string()
        } else {
            service
        };
        let fp = fingerprint(port as i32, &check_id, &service_label, "");
        let stamp = now_rfc3339_nano();
        let hypothesis = Hypothesis {
            id: new_id("hyp"),
            engagement_id: engagement.id.clone(),
            host: host.to_string(),
            claim: format!("{check_id} follow-up on {host}:{port}"),
            rationale:
                "A completed check produced enough protocol context to unlock this follow-up."
                    .to_string(),
            confidence: "medium".to_string(),
            severity: "low".to_string(),
            status: "proposed".to_string(),
            fingerprint: fp.clone(),
            check_action: action.clone(),
            created_at: stamp.clone(),
            updated_at: stamp,
            port,
            proto: proto.clone(),
            service: service_label.clone(),
            check_id: check_id.clone(),
            check_class: "safe".to_string(),
            check_status: "none".to_string(),
            check_result: String::new(),
        };
        store
            .add_hypothesis(&hypothesis)
            .map_err(|error| error.to_string())?;
        store
            .refresh_hypothesis_meta(
                &engagement.id,
                host,
                &fp,
                port,
                "tcp",
                &service_label,
                "tls-cert",
                "safe",
                &action,
            )
            .map_err(|error| error.to_string())?;
    }
    reconcile_deep_hypotheses(store, engagement, host, details)?;
    Ok(())
}

fn reconcile_deep_hypotheses(
    store: &Store,
    engagement: &Engagement,
    host: &str,
    details: &Value,
) -> Result<(), String> {
    let Some(ports) = details["open_ports"].as_array() else {
        return Ok(());
    };
    if ports.is_empty() {
        return Ok(());
    }
    let current: BTreeSet<(i64, String)> = ports
        .iter()
        .filter_map(|value| {
            let port = value["port"].as_u64()? as i64;
            let proto = value["proto"].as_str().unwrap_or("tcp").to_string();
            Some((port, proto))
        })
        .collect();
    let rows = store
        .hypotheses(&engagement.id)
        .map_err(|error| error.to_string())?;
    for row in rows {
        if row.host != host || row.port <= 0 || row.status == "dismissed" {
            continue;
        }
        if !matches!(
            row.check_id.as_str(),
            "deep-service"
                | "deep-vuln"
                | "udp-service"
                | "udp-vuln"
                | "unidentified-probe"
                | "ntp-info"
                | "snmp-info"
        ) {
            continue;
        }
        let proto = if row.proto.is_empty() {
            "tcp".to_string()
        } else {
            row.proto.clone()
        };
        if !current.contains(&(row.port, proto)) {
            let _ = store.set_hypothesis_status(&row.id, "dismissed");
            let _ = store.resolve_findings_for_hypothesis(&engagement.id, &row.id, "resolved");
        }
    }
    Ok(())
}

fn seed_deep_discovery(store: &Store, engagement: &Engagement, host: &str) -> Result<(), String> {
    let existing = store
        .hypotheses(&engagement.id)
        .map_err(|error| error.to_string())?;
    if existing
        .iter()
        .any(|row| row.host == host && row.check_id == "deep-discovery")
    {
        return Ok(());
    }
    let fp = fingerprint(0, "deep-discovery", "host", "");
    let stamp = now_rfc3339_nano();
    let check_action = format!(
                "nmap -Pn -n -p- -sV --version-light --max-retries 1 --max-rate 1000 -oG - {host}; nmap -Pn -n -sU -p 53,67,68,69,111,123,137,138,161,162,389,427,500,512,513,514,520,546,547,623,631,1701,1900,2049,3478,3702,4500,5060,5353,5355,11211 --max-retries 1 --max-rate 300 --host-timeout 120s -oG - {host}"
    );
    let hypothesis = Hypothesis {
        id: new_id("hyp"),
        engagement_id: engagement.id.clone(),
        host: host.to_string(),
        claim: format!("Deep TCP/UDP discovery needed on {host}"),
        rationale: "The engagement should enumerate all TCP ports and the top UDP services before deeper validation.".to_string(),
        confidence: "medium".to_string(),
        severity: "info".to_string(),
        status: "proposed".to_string(),
        fingerprint: fp.clone(),
        check_action: check_action.clone(),
        created_at: stamp.clone(),
        updated_at: stamp,
        port: 0,
        proto: "host".to_string(),
        service: "host".to_string(),
        check_id: "deep-discovery".to_string(),
        check_class: "safe".to_string(),
        check_status: "none".to_string(),
        check_result: String::new(),
    };
    store
        .add_hypothesis(&hypothesis)
        .map_err(|error| error.to_string())?;
    store
        .refresh_hypothesis_meta(
            &engagement.id,
            host,
            &fp,
            0,
            "host",
            "host",
            "deep-discovery",
            "safe",
            &check_action,
        )
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn add_dynamic_hypotheses(
    store: &Store,
    engagement: &Engagement,
    host: &str,
    details: &Value,
) -> Result<(), String> {
    let Some(ports) = details["dynamic_ports"].as_array() else {
        return Ok(());
    };
    let existing = store
        .hypotheses(&engagement.id)
        .map_err(|error| error.to_string())?;
    for value in ports.iter().take(8) {
        let Some(port) = value.as_u64() else {
            continue;
        };
        if !(1..=65535).contains(&port) {
            continue;
        }
        let port = port as i64;
        if existing
            .iter()
            .any(|row| row.host == host && row.port == port && row.check_id == "dynamic-service")
        {
            continue;
        }
        let fp = fingerprint(port as i32, "dynamic-service", "dynamic-rpc", "");
        let stamp = now_rfc3339_nano();
        let check_action = format!("nmap -Pn -p{port} -sV {host}");
        let hypothesis = Hypothesis {
            id: new_id("hyp"),
            engagement_id: engagement.id.clone(),
            host: host.to_string(),
            claim: format!("Dynamic endpoint on {host}:{port} needs identification"),
            rationale: "The endpoint mapper advertised a dynamic TCP endpoint; identify the service before assessing it.".to_string(),
            confidence: "medium".to_string(),
            severity: "info".to_string(),
            status: "proposed".to_string(),
            fingerprint: fp.clone(),
            check_action: check_action.clone(),
            created_at: stamp.clone(),
            updated_at: stamp,
            port,
            proto: "tcp".to_string(),
            service: "dynamic-rpc".to_string(),
            check_id: "dynamic-service".to_string(),
            check_class: "safe".to_string(),
            check_status: "none".to_string(),
            check_result: String::new(),
        };
        store
            .add_hypothesis(&hypothesis)
            .map_err(|error| error.to_string())?;
        store
            .refresh_hypothesis_meta(
                &engagement.id,
                host,
                &fp,
                port,
                "tcp",
                "dynamic-rpc",
                "dynamic-service",
                "safe",
                &check_action,
            )
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn method_row(check_id: &str) -> Option<&'static crate::knowledge::Row> {
    crate::knowledge::load()
        .rows
        .iter()
        .find(|row| row.id == check_id || row.legacy_id == check_id || row.interpreter == check_id)
}

fn fact_set(hosts: &[HostEvidence], hypotheses: &[Hypothesis]) -> BTreeSet<String> {
    let mut facts = BTreeSet::new();
    for host in hosts {
        facts.insert(format!("host:{}", host.ip));
        for name in &host.names {
            facts.insert(format!("hostname:{}", name.to_ascii_lowercase()));
        }
        for service in open_services(host) {
            facts.insert(format!("port:{}", service.port));
            if !service.service.is_empty() {
                facts.insert(format!("service:{}", service.service.to_ascii_lowercase()));
            }
        }
    }
    for hypothesis in hypotheses {
        if hypothesis.check_status == "done" {
            facts.insert(format!("checked:{}", hypothesis.check_id));
        }
        let Ok(result) = serde_json::from_str::<Value>(&hypothesis.check_result) else {
            continue;
        };
        let Some(details) = result.get("details") else {
            continue;
        };
        if let Some(hostname) = details["hostname"].as_str() {
            facts.insert(format!("hostname:{}", hostname.to_ascii_lowercase()));
        }
        if details["coercion"].as_bool() == Some(true) {
            facts.insert("rpcdump:coercion".to_string());
        }
        if details["endpoints"].as_u64().unwrap_or(0) > 0 {
            facts.insert("rpcdump:endpoints".to_string());
        }
        for port in details["dynamic_ports"].as_array().into_iter().flatten() {
            if let Some(port) = port.as_u64() {
                facts.insert(format!("dynamic_port:{port}"));
            }
        }
    }
    facts
}

fn requires_met(row: Option<&crate::knowledge::Row>, facts: &BTreeSet<String>) -> bool {
    let Some(row) = row else {
        return true;
    };
    row.requires
        .split([',', ';'])
        .map(str::trim)
        .filter(|fact| !fact.is_empty())
        .all(|fact| facts.contains(fact))
}

fn method_unlocks(check_id: &str, unlock: &str) -> bool {
    method_row(check_id)
        .map(|row| {
            row.unlocks
                .split([',', ';'])
                .map(str::trim)
                .any(|candidate| candidate == unlock)
        })
        .unwrap_or(false)
}

fn chain_score(hypothesis: &Hypothesis) -> i32 {
    let confidence = match hypothesis.confidence.as_str() {
        "low" => 3,
        "medium" => 2,
        "high" => 1,
        _ => 1,
    };
    let severity = match hypothesis.severity.as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    };
    let mut score = confidence + severity;
    if hypothesis.check_id == "deep-discovery" {
        score += 5;
    }
    if let Some(row) = method_row(&hypothesis.check_id) {
        let reliability = match row.reliability.as_str() {
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 2,
        };
        let cost = match row.cost.as_str() {
            "low" => 3,
            "medium" => 2,
            "high" => 1,
            _ => 2,
        };
        score += reliability * 2 - cost;
    }
    score
}

/// Assess progress, stored on the engagement so the UI can poll while the
/// chain runs in the background. The store write is the progress record.
fn store_assess_progress(
    engagement_id: &str,
    phase: &str,
    tested: usize,
    findings: usize,
    failed: usize,
) {
    ASSESS_PROGRESS
        .get_or_init(std::sync::Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            engagement_id.to_string(),
            json!({
                "phase": phase,
                "tested": tested,
                "findings": findings,
                "failed": failed,
            }),
        );
}

pub fn assess_progress(engagement_id: &str) -> Option<Value> {
    ASSESS_PROGRESS
        .get_or_init(std::sync::Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(engagement_id)
        .cloned()
}

static ASSESS_PROGRESS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Value>>> =
    std::sync::OnceLock::new();

static ASSESS_ACTIVE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

/// Spawn the background best-first safe-check chain for `engagement`.
/// `Ok(false)` means a chain is already active (the caller answers 409);
/// `Err` means the thread could not start, which is a different failure.
fn spawn_chain_worker(store: &Store, engagement: &Engagement) -> Result<bool, String> {
    let mut active = ASSESS_ACTIVE
        .get_or_init(std::sync::Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !active.insert(engagement.id.clone()) {
        return Ok(false);
    }
    drop(active);
    let worker_store = store.clone();
    let worker_engagement = engagement.clone();
    let worker_id = engagement.id.clone();
    let active_key = engagement.id.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("vapt-chain-{worker_id}"))
        .spawn(move || {
            store_assess_progress(&worker_id, "chain", 0, 0, 0);
            let mut tested = 0usize;
            let mut findings = 0usize;
            let mut failed = 0usize;
            let mut budget = 100usize;
            while budget > 0 {
                let rows = match worker_store.hypotheses(&worker_id) {
                    Ok(rows) => rows,
                    Err(_) => break,
                };
                let hosts = match collect_evidence(&worker_store, &worker_engagement) {
                    Ok(hosts) => hosts,
                    Err(_) => break,
                };
                let facts = fact_set(&hosts, &rows);
                let candidate = rows
                    .iter()
                    .filter(|row| {
                        row.check_class == "safe"
                            && row.check_status == "none"
                            && !row.check_id.is_empty()
                            && !matches!(row.status.as_str(), "confirmed" | "dismissed")
                            && requires_met(method_row(&row.check_id), &facts)
                    })
                    .max_by_key(|row| chain_score(row));
                let Some(hypothesis) = candidate else {
                    break;
                };
                // The engagement is re-read each iteration: clearing the
                // authorization or narrowing the scope mid-chain must stop the
                // chain now, not at the next assess.
                let fresh = match worker_store.get_engagement(&worker_id) {
                    Ok(Some(fresh)) => fresh,
                    _ => break,
                };
                if fresh.authorization.trim().is_empty() {
                    let _ = worker_store.record_audit_event(&AuditEvent {
                        id: new_id("audit"),
                        engagement_id: worker_id.clone(),
                        kind: "chain_stopped".to_string(),
                        actor: "operator".to_string(),
                        detail_json: json!({"reason": "authorization cleared"}).to_string(),
                        created_at: now_rfc3339_nano(),
                    });
                    break;
                }
                let scope = crate::vapt_scope::load_scope(&fresh.scope_json);
                if !crate::vapt_scope::ip_in_scope(&scope, &fresh.cidr, &hypothesis.host) {
                    let _ = worker_store.record_audit_event(&crate::vapt_scope::refusal_event(
                        &worker_id,
                        hypothesis,
                        "target is outside the engagement scope",
                    ));
                    break;
                }
                let id = hypothesis.id.clone();
                let check_id = hypothesis.check_id.clone();
                let host = hypothesis.host.clone();
                let port = hypothesis.port;
                let response = run_check(Some(&worker_store), &worker_id, &id);
                budget -= 1;
                if response.status != 200 {
                    failed += 1;
                    continue;
                }
                tested += 1;
                let parsed = serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null);
                let found = parsed["finding"].is_object();
                if found {
                    findings += 1;
                }
                store_assess_progress(&worker_id, "chain", tested, findings, failed);
                if method_unlocks(&check_id, "dynamic-service") {
                    if let Some(result) = parsed["hypothesis"]["check_result"]
                        .as_str()
                        .and_then(|text| serde_json::from_str::<Value>(text).ok())
                    {
                        if let Some(details) = result.get("details") {
                            let _ = add_dynamic_hypotheses(
                                &worker_store,
                                &worker_engagement,
                                &host,
                                details,
                            );
                        }
                    }
                }
                if check_id == "deep-discovery" {
                    if let Some(result) = parsed["hypothesis"]["check_result"]
                        .as_str()
                        .and_then(|text| serde_json::from_str::<Value>(text).ok())
                    {
                        if let Some(details) = result.get("details") {
                            let _ = add_deep_hypotheses(
                                &worker_store,
                                &worker_engagement,
                                &host,
                                details,
                            );
                        }
                    }
                }
                if let Some(result) = parsed["hypothesis"]["check_result"]
                    .as_str()
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
                {
                    if let Some(details) = result.get("details") {
                        let _ = add_followup_hypotheses(
                            &worker_store,
                            &worker_engagement,
                            &host,
                            port,
                            details,
                        );
                    }
                }
            }
            let _ = worker_store.record_audit_event(&AuditEvent {
                id: new_id("audit"),
                engagement_id: worker_id.clone(),
                kind: "chain_stopped".to_string(),
                actor: crate::vapt_scope::DEFAULT_ACTOR.to_string(),
                detail_json: json!({"reason": "chain finished", "tested": tested}).to_string(),
                created_at: now_rfc3339_nano(),
            });
            store_assess_progress(&worker_id, "done", tested, findings, failed);
            ASSESS_ACTIVE
                .get_or_init(std::sync::Mutex::default)
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&worker_id);
        });
    if let Err(error) = spawned {
        // The worker never started, so nothing will remove the active marker;
        // leaving it would make every later assess answer 409 forever.
        ASSESS_ACTIVE
            .get_or_init(std::sync::Mutex::default)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&active_key);
        eprintln!(
            "netvapt: cannot start the assess worker for {}: {error}",
            engagement.id
        );
        return Err(format!("cannot start the assess worker: {error}"));
    }
    Ok(true)
}

/// Startup recovery for the automated flow. The chain worker lives in this
/// process, so a restart kills it with its budget unspent; the engagement is
/// already authorised and has safe hypotheses that never ran. Resuming is the
/// whole point of the flow being automatic — but only for an engagement whose
/// authorisation is on record. An unauthorised one stays parked.
///
/// Called once, before the listener binds, so a resumed worker cannot race a
/// request that starts the same chain.
pub fn resume_interrupted_chains(store: &Store) -> usize {
    let engagements = match store.engagements_with_pending_checks() {
        Ok(engagements) => engagements,
        Err(error) => {
            eprintln!("netvapt: cannot list engagements for chain recovery: {error}");
            return 0;
        }
    };
    let mut resumed = 0;
    for engagement in engagements {
        match spawn_chain_worker(store, &engagement) {
            Ok(true) => {
                resumed += 1;
                eprintln!(
                    "netvapt: resumed the safe-check chain for engagement {}",
                    engagement.id
                );
            }
            Ok(false) => {}
            Err(error) => eprintln!(
                "netvapt: cannot resume the safe-check chain for {}: {error}",
                engagement.id
            ),
        }
    }
    resumed
}

/// `POST /api/m/netvapt/engagements/{id}/authorization` — record the operator's
/// authorisation for this engagement. Recording it is what unblocks the safe-check
/// chain: an engagement created by the automated discovery flow starts its chain
/// here rather than at assess time, because no check may run unauthorised.
///
/// The body may also carry `authorized_by` (recorded in the audit trail, not
/// authenticated) and `scope` (validated and stored with the authorization, so
/// the two decisions land together and are audited together).
pub fn set_authorization(store: Option<&Store>, id: &str, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };
    let authorization = body["authorization"].as_str().unwrap_or("").trim();
    if authorization.chars().count() > 4000 {
        return Response::json(400, json!({ "error": "authorization is too long" }));
    }
    let actor = crate::vapt_scope::actor_of(&body);
    // A scope that does not validate is a 400 before anything is written.
    let scope_json = if body.get("scope").is_some_and(|scope| !scope.is_null()) {
        match crate::vapt_scope::parse_scope_body(&body["scope"]) {
            Ok(spec) => Some(crate::vapt_scope::scope_json(&spec)),
            Err(error) => return Response::json(400, json!({ "error": error })),
        }
    } else {
        None
    };
    match store.set_engagement_authorization(id, authorization) {
        Ok(true) => {}
        Ok(false) => return Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    }
    if let Some(scope_json) = scope_json {
        if let Err(error) = store.set_engagement_scope(id, &scope_json, &actor) {
            return Response::json(500, json!({ "error": error.to_string() }));
        }
    }
    // A fresh authorisation on an idle engagement starts the automated chain:
    // this is the step the discovery-completion flow waits on.
    let mut chain = "idle".to_string();
    if !authorization.is_empty() {
        if let Ok(Some(engagement)) = store.get_engagement(id) {
            match spawn_chain_worker(store, &engagement) {
                Ok(true) => {
                    store_assess_progress(&engagement.id, "chain", 0, 0, 0);
                    chain = "started".to_string();
                }
                Ok(false) => chain = "already running".to_string(),
                Err(error) => {
                    eprintln!(
                        "netvapt: cannot start the assess worker for {}: {error}",
                        engagement.id
                    );
                    chain = format!("failed: {error}");
                }
            }
        }
    }
    Response::json(
        200,
        json!({ "authorization": authorization, "assess": chain }),
    )
}

/// `POST /api/m/netvapt/engagements/{id}/scope` — replace the engagement's
/// recorded scope. The body is the scope object (or scope-file text) accepted
/// by `vapt_scope::parse_scope_body`.
pub fn set_scope(store: Option<&Store>, id: &str, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };
    // The body may be the scope object directly, or {"scope": {...}}.
    let scope_body = if body.get("scope").is_some() {
        &body["scope"]
    } else {
        &body
    };
    let spec = match crate::vapt_scope::parse_scope_body(scope_body) {
        Ok(spec) => spec,
        Err(error) => return Response::json(400, json!({ "error": error })),
    };
    let scope_json = crate::vapt_scope::scope_json(&spec);
    let actor = crate::vapt_scope::actor_of(&body);
    match store.set_engagement_scope(id, &scope_json, &actor) {
        Ok(true) => Response::json(
            200,
            json!({
                "scope": {
                    "cidrs": spec.cidrs,
                    "hosts": spec.hosts,
                    "excluded": spec.excluded,
                },
            }),
        ),
        Ok(false) => Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

/// `GET /api/m/netvapt/engagements/{id}/audit` — the append-only audit trail,
/// oldest first.
pub fn audit(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    if store.get_engagement(id).ok().flatten().is_none() {
        return Response::json(404, json!({ "error": "engagement not found" }));
    }
    match store.audit_events(id) {
        Ok(events) => Response::json(
            200,
            json!({ "events": events.iter().map(audit_view).collect::<Vec<Value>>() }),
        ),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

/// `GET /api/m/netvapt/engagements/{id}/audit.csv` — the audit trail as a
/// spreadsheet, with the same formula-cell escaping `summary_csv` uses.
pub fn audit_csv(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    if store.get_engagement(id).ok().flatten().is_none() {
        return Response::json(404, json!({ "error": "engagement not found" }));
    }
    let events = match store.audit_events(id) {
        Ok(events) => events,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let mut csv = String::from("created_at,kind,actor,detail\n");
    for event in &events {
        csv.push_str(&format!(
            "{},{},{},{}\n",
            csv_cell(&event.created_at),
            csv_cell(&event.kind),
            csv_cell(&event.actor),
            csv_cell(&event.detail_json),
        ));
    }
    Response {
        status: 200,
        content_type: "text/csv; charset=utf-8",
        headers: vec![(
            "Content-Disposition",
            format!("attachment; filename=\"vapt-{id}-audit.csv\""),
        )],
        body: csv.into_bytes(),
    }
}

/// `POST /api/m/netvapt/engagements/{id}/assess` — the gate and seeding run on the
/// request thread, the safe-check chain moves to a background worker. An engagement
/// without a recorded authorisation parks in "awaiting_authorization": no check may
/// run unauthorised, and recording the authorisation (set_authorization) is what
/// starts the chain.
pub fn assess(store: Option<&Store>, engagement_id: &str, deep: bool) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let Some(engagement) = store.get_engagement(engagement_id).ok().flatten() else {
        return Response::json(404, json!({ "error": "engagement not found" }));
    };
    let engagement_id = engagement.id.clone();

    // The gate and seeding are fast (no network): run them on the request thread
    // so the caller gets the counts immediately. The chain loop moves to a
    // background thread — 25+ safe checks at 20 s each would hold the HTTP
    // connection for minutes.
    let hosts = match collect_evidence(store, &engagement) {
        Ok(hosts) => hosts,
        Err(error) => return Response::json(500, json!({ "error": error })),
    };
    let hypotheses = match store.hypotheses(&engagement_id) {
        Ok(rows) => rows,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let mut false_positives = 0usize;
    let mut skipped = 0usize;
    for hypothesis in &hypotheses {
        if matches!(hypothesis.status.as_str(), "confirmed" | "dismissed") {
            skipped += 1;
            continue;
        }
        if let Some(reason) = false_positive_reason(hypothesis, &hosts) {
            let result = json!({
                "verdict": "false-positive",
                "summary": reason,
                "evidence": "",
            })
            .to_string();
            let _ = store.set_hypothesis_check(&hypothesis.id, "done", &result);
            let _ = store.set_hypothesis_status(&hypothesis.id, "dismissed");
            let _ =
                store.resolve_findings_for_hypothesis(&engagement_id, &hypothesis.id, "resolved");
            false_positives += 1;
            continue;
        }
        if hypothesis.check_class == "retired" {
            skipped += 1;
            continue;
        }
    }

    if deep {
        // Deep discovery is a full-port version sweep: it must respect the
        // recorded scope, not just the run's CIDR.
        let scope = crate::vapt_scope::load_scope(&engagement.scope_json);
        let mut out_of_scope = 0usize;
        for host in &hosts {
            if host.excluded || !crate::vapt_scope::ip_in_scope(&scope, &engagement.cidr, &host.ip)
            {
                out_of_scope += 1;
                continue;
            }
            let _ = seed_deep_discovery(store, &engagement, &host.ip);
        }
        if out_of_scope > 0 {
            eprintln!(
                "netvapt: assess skipped {out_of_scope} host(s) outside the engagement scope"
            );
        }
    }

    // Seed follow-ups already advertised by completed checks.
    let hypotheses = match store.hypotheses(&engagement_id) {
        Ok(rows) => rows,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    for hypothesis in &hypotheses {
        if hypothesis.check_status != "done" {
            continue;
        }
        if let Ok(result) = serde_json::from_str::<Value>(&hypothesis.check_result) {
            if let Some(details) = result.get("details") {
                let _ = add_followup_hypotheses(
                    store,
                    &engagement,
                    &hypothesis.host,
                    hypothesis.port,
                    details,
                );
            }
            if hypothesis.check_id == "deep-discovery" {
                if let Ok(result) = serde_json::from_str::<Value>(&hypothesis.check_result) {
                    if let Some(details) = result.get("details") {
                        let _ = add_deep_hypotheses(store, &engagement, &hypothesis.host, details);
                    }
                }
            }
        }
    }

    // No authorisation, no chain: run_check refuses every check (403) and the
    // worker would burn its budget on refusals. Parking here is honest — the UI
    // shows the phase and recording the authorisation starts the chain.
    if engagement.authorization.trim().is_empty() {
        store_assess_progress(&engagement_id, "awaiting_authorization", 0, 0, 0);
        return Response::json(
            202,
            json!({
                "engagement_id": engagement_id,
                "false_positives": false_positives,
                "skipped": skipped,
                "status": "awaiting authorization — record the engagement authorization to start the safe-check chain",
            }),
        );
    }
    match spawn_chain_worker(store, &engagement) {
        Ok(true) => {}
        Ok(false) => {
            return Response::json(
                409,
                json!({ "error": "assess is already running for this engagement" }),
            );
        }
        Err(error) => return Response::json(500, json!({ "error": error })),
    }
    store_assess_progress(&engagement_id, "chain", 0, 0, 0);
    Response::json(
        202,
        json!({
            "engagement_id": engagement_id,
            "false_positives": false_positives,
            "skipped": skipped,
            "status": "assess started — poll the engagement for progress",
        }),
    )
}

/// `POST /api/m/netvapt/engagements/{id}/findings/{finding}/retest` - rerun the
/// hypothesis behind a finding. A negative result resolves the finding.
pub fn retest_finding(store: Option<&Store>, engagement_id: &str, finding_id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let findings = match store.findings(engagement_id) {
        Ok(findings) => findings,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let Some(finding) = findings.iter().find(|row| row.id == finding_id) else {
        return Response::json(404, json!({ "error": "finding not found" }));
    };
    run_check(Some(store), engagement_id, &finding.hypothesis_id)
}

/// `POST /api/m/netvapt/engagements/{id}/findings/{finding}/status` - manual
/// open/resolved transition (the retest path does this automatically).
pub fn set_finding_status(
    store: Option<&Store>,
    engagement_id: &str,
    finding_id: &str,
    request: &Request,
) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };
    let status = body["status"].as_str().unwrap_or("").trim();
    if !matches!(status, "open" | "resolved") {
        return Response::json(400, json!({ "error": "status must be open or resolved" }));
    }
    match store.set_finding_status(engagement_id, finding_id, status) {
        Ok(true) => Response::json(200, json!({ "updated": true, "status": status })),
        Ok(false) => Response::json(404, json!({ "error": "finding not found" })),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

fn csv_cell(value: &str) -> String {
    let value = value.replace(['\r', '\n'], " ");
    let guarded = if value.starts_with(['=', '+', '-', '@']) {
        format!("'{value}")
    } else {
        value
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

/// `GET /api/m/netvapt/engagements/{id}/summary.csv` - spreadsheet-ready service rows.
pub fn summary_csv(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let engagement = match store.get_engagement(id) {
        Ok(Some(engagement)) => engagement,
        Ok(None) => return Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let hosts = collect_evidence(store, &engagement).unwrap_or_default();
    let all_hypotheses = store.hypotheses(id).unwrap_or_default();
    let hypotheses = visible_hypotheses(&all_hypotheses, &hosts);
    let findings = store.findings(id).unwrap_or_default();
    let mut csv = String::from(
        "ip,device_type,firewall,filtered_ports,names,vendor,os,port,service,product,version,identified,cpe,tunnel,method,hypotheses,high,medium,low,findings\n",
    );
    for host in &hosts {
        let (firewall, filtered) = firewall_state(host);
        for service in open_services(host) {
            let matching: Vec<&Hypothesis> = hypotheses
                .iter()
                .filter(|hypothesis| {
                    hypothesis.host == host.ip && hypothesis.port == service.port as i64
                })
                .collect();
            let high = matching
                .iter()
                .filter(|hypothesis| {
                    hypothesis.severity == "critical" || hypothesis.severity == "high"
                })
                .count();
            let medium = matching
                .iter()
                .filter(|hypothesis| hypothesis.severity == "medium")
                .count();
            let low = matching.len() - high - medium;
            let finding_count = matching
                .iter()
                .filter(|hypothesis| {
                    findings
                        .iter()
                        .any(|finding| finding.hypothesis_id == hypothesis.id)
                })
                .count();
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                csv_cell(&host.ip),
                csv_cell(device_type(host)),
                csv_cell(firewall),
                filtered,
                csv_cell(&host.names.join("; ")),
                csv_cell(&host.vendor),
                csv_cell(&host.os),
                service.port,
                csv_cell(&service.service),
                csv_cell(&service.product),
                csv_cell(&service.version),
                u8::from(service_identified(service)),
                csv_cell(&service.cpe.join(", ")),
                csv_cell(&service.tunnel),
                csv_cell(&service.method),
                matching.len(),
                high,
                medium,
                low,
                finding_count
            ));
        }
    }
    Response {
        status: 200,
        content_type: "text/csv; charset=utf-8",
        headers: vec![(
            "Content-Disposition",
            "attachment; filename=\"vapt-summary.csv\"".to_string(),
        )],
        body: csv.into_bytes(),
    }
}

/// `GET /api/m/netvapt/engagements/{id}/summary` - compact machine-readable assessment.
pub fn summary(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let engagement = match store.get_engagement(id) {
        Ok(Some(engagement)) => engagement,
        Ok(None) => return Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let hosts = collect_evidence(store, &engagement).unwrap_or_default();
    let all_hypotheses = store.hypotheses(id).unwrap_or_default();
    let hypotheses = visible_hypotheses(&all_hypotheses, &hosts);
    let findings = store.findings(id).unwrap_or_default();
    let checks = store.engagement_checks(id, 200).unwrap_or_default();
    let mut covered: std::collections::HashSet<(String, i32)> = std::collections::HashSet::new();
    for hypothesis in &hypotheses {
        if hypothesis.port > 0 {
            covered.insert((hypothesis.host.clone(), hypothesis.port as i32));
        }
    }
    let mut open_total = 0usize;
    let mut covered_services = 0usize;
    let mut identified_services = 0usize;
    let devices: Vec<Value> = hosts
        .iter()
        .map(|host| {
            let services: Vec<&ServiceEvidence> = open_services(host).collect();
            open_total += services.len();
            covered_services += services
                .iter()
                .filter(|service| covered.contains(&(host.ip.clone(), service.port)))
                .count();
            identified_services += services
                .iter()
                .filter(|service| service_identified(service))
                .count();
            let host_hypotheses: Vec<&Hypothesis> = hypotheses
                .iter()
                .filter(|hypothesis| hypothesis.host == host.ip)
                .collect();
            let high = host_hypotheses
                .iter()
                .filter(|hypothesis| {
                    hypothesis.severity == "critical" || hypothesis.severity == "high"
                })
                .count();
            let medium = host_hypotheses
                .iter()
                .filter(|hypothesis| hypothesis.severity == "medium")
                .count();
            let (firewall, filtered_ports) = firewall_state(host);
            json!({
                "ip": host.ip,
                "names": host.names,
                "vendor": host.vendor,
                "os": host.os,
                "device_type": device_type(host),
                "firewall": firewall,
                "filtered_ports": filtered_ports,
                "open_services": services.len(),
                "identified_services": services
                    .iter()
                    .filter(|service| service_identified(service))
                    .count(),
                "hypotheses": host_hypotheses.len(),
                "high": high,
                "medium": medium,
                "low": host_hypotheses.len() - high - medium,
                "findings": findings.iter().filter(|finding| finding.host == host.ip).count(),
                "risks": risks(host),
            })
        })
        .collect();
    Response::json(
        200,
        json!({
            "engagement": {
                "id": engagement.id,
                "name": engagement.name,
                "cidr": engagement.cidr,
                "status": engagement.status,
                "authorization": engagement.authorization,
                "authorization_recorded": !engagement.authorization.trim().is_empty(),
                "scope": engagement_view(&engagement)["scope"],
                "audit_events": store.audit_events(id).map(|events| events.len()).unwrap_or(0),
            },
            "totals": {
                "devices": hosts.len(),
                "open_services": open_total,
                "identified_services": identified_services,
                "unidentified_services": open_total.saturating_sub(identified_services),
                "covered_services": covered_services,
                "uncovered_services": open_total.saturating_sub(covered_services),
                "hypotheses": hypotheses.len(),
                "findings": findings.len(),
                "checks": checks.len(),
            },
            "devices": devices,
        }),
    )
}

/// `GET /api/m/netvapt/engagements/{id}/report` - Markdown report with evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportMode {
    Findings,
    Full,
    Tests,
}

fn report_mode(request: &Request) -> ReportMode {
    let value = request
        .query
        .iter()
        .find(|(name, _)| name == "mode")
        .map(|(_, value)| value.to_ascii_lowercase())
        .unwrap_or_else(|| "full".to_string());
    match value.as_str() {
        "findings" | "findings-only" => ReportMode::Findings,
        "tests" | "test-cases" | "cases" => ReportMode::Tests,
        _ => ReportMode::Full,
    }
}

impl ReportMode {
    fn label(self) -> &'static str {
        match self {
            ReportMode::Findings => "findings",
            ReportMode::Full => "full",
            ReportMode::Tests => "tests",
        }
    }
}

pub fn report(store: Option<&Store>, id: &str, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let engagement = match store.get_engagement(id) {
        Ok(Some(engagement)) => engagement,
        Ok(None) => return Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let hosts = collect_evidence(store, &engagement).unwrap_or_default();
    let all_hypotheses = store.hypotheses(id).unwrap_or_default();
    let hypotheses = visible_hypotheses(&all_hypotheses, &hosts);
    let findings = store.findings(id).unwrap_or_default();
    let actionable_findings: Vec<&EngagementFinding> = findings
        .iter()
        .filter(|finding| !is_observation_finding(finding))
        .collect();
    let observations: Vec<&EngagementFinding> = findings
        .iter()
        .filter(|finding| is_observation_finding(finding))
        .collect();
    let checks = store.engagement_checks(id, 200).unwrap_or_default();
    let audit = store.audit_events(id).unwrap_or_default();
    let runs = store.net_runs_for_engagement(id).unwrap_or_default();
    let mode = report_mode(request);
    let confirmed = hypotheses
        .iter()
        .filter(|row| row.status == "confirmed")
        .count();
    let dismissed = hypotheses
        .iter()
        .filter(|row| row.status == "dismissed")
        .count();

    let mut md = String::new();
    md.push_str(&format!(
        "# VAPT report — {} ({})\n\n",
        engagement.name,
        mode.label()
    ));
    md.push_str(&format!("- Network: `{}`\n", engagement.cidr));
    md.push_str(&format!("- Interface: `{}`\n", engagement.iface));
    md.push_str(&format!(
        "- Authorization: {}\n",
        if engagement.authorization.trim().is_empty() {
            "**not recorded**".to_string()
        } else {
            engagement.authorization.clone()
        }
    ));
    md.push_str(&format!("- Opened: {}\n", engagement.created_at));
    // The recorded scope is what a check was allowed to touch; a defaulted
    // scope means "the engagement CIDR", which is stated rather than implied.
    let spec = crate::vapt_scope::load_scope(&engagement.scope_json);
    let list = |entries: &[String]| {
        if entries.is_empty() {
            "-".to_string()
        } else {
            entries
                .iter()
                .map(|entry| format!("`{entry}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    if engagement.scope_json.trim().is_empty() {
        md.push_str(&format!(
            "- Scope: the engagement network `{}` (no scope recorded)\n\n",
            engagement.cidr
        ));
    } else {
        md.push_str(&format!(
            "- Scope networks: {}\n- Scope hosts: {}\n- Scope excluded: {}\n\n",
            list(&spec.cidrs),
            list(&spec.hosts),
            list(&spec.excluded),
        ));
    }
    md.push_str(&format!(
        "- Tokens: {} / {} (input {} / output {})\n",
        engagement.input_tokens + engagement.output_tokens,
        engagement.token_budget,
        engagement.input_tokens,
        engagement.output_tokens
    ));
    md.push_str(&format!(
        "- Context compiled: {} estimated tokens | {} assistant call(s) | {} cache hit(s)\n\n",
        engagement.context_tokens, engagement.assistant_calls, engagement.cache_hits
    ));
    md.push_str("## Summary\n\n");
    md.push_str(&format!(
        "- Devices: {}\n- Hypotheses: {} ({} confirmed, {} dismissed)\n- Checks executed: {}\n",
        hosts.len(),
        hypotheses.len(),
        confirmed,
        dismissed,
        checks.len()
    ));
    if mode != ReportMode::Tests {
        md.push_str(&format!(
            "- Findings: {}\n- Observations: {}\n",
            actionable_findings.len(),
            observations.len()
        ));
    }
    md.push('\n');

    md.push_str("## Scope and inventory\n\n");
    md.push_str(&format!(
        "- IP range: `{}`\n- Interface: `{}`\n- Linked runs: {}\n- Authorization: {}\n\n",
        engagement.cidr,
        engagement.iface,
        runs.iter()
            .map(|run| format!("`{}` ({})", run.cidr, run.status))
            .collect::<Vec<String>>()
            .join(", "),
        if engagement.authorization.trim().is_empty() {
            "**not recorded**".to_string()
        } else {
            engagement.authorization.clone()
        }
    ));
    md.push_str("| Host | Scope | Type | Open ports | Services |\n");
    md.push_str("|---|---|---|---|---|\n");
    for host in &hosts {
        let services: Vec<&ServiceEvidence> = open_services(host).collect();
        md.push_str(&format!(
            "| `{}` | {} | {} | {} | {} |\n",
            host.ip,
            if host.excluded {
                "excluded"
            } else {
                "in scope"
            },
            device_type(host),
            services
                .iter()
                .map(|service| service.port.to_string())
                .collect::<Vec<String>>()
                .join(", "),
            services
                .iter()
                .map(|service| format!(
                    "{}/{}{}",
                    service.port,
                    if service.service.is_empty() {
                        "unknown"
                    } else {
                        &service.service
                    },
                    if service.version.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", service.version)
                    }
                ))
                .collect::<Vec<String>>()
                .join(", ")
        ));
    }
    md.push('\n');
    let coverage = port_coverage(&hosts, &hypotheses);

    if mode != ReportMode::Findings {
        md.push_str("## Assessment\n\n");
        let mut findings_by_host: HashMap<&str, usize> = HashMap::new();
        for finding in &actionable_findings {
            *findings_by_host.entry(finding.host.as_str()).or_default() += 1;
        }
        md.push_str(
            "| Device | Type | Firewall | Open | High+ | Medium | Low/Info | Findings | Risks |\n",
        );
        md.push_str("|---|---|---|---:|---:|---:|---:|---:|---|\n");
        for host in &hosts {
            let open = open_services(host).count();
            let mut high = 0usize;
            let mut medium = 0usize;
            let mut low = 0usize;
            for hypothesis in hypotheses
                .iter()
                .filter(|hypothesis| hypothesis.host == host.ip)
            {
                match hypothesis.severity.as_str() {
                    "critical" | "high" => high += 1,
                    "medium" => medium += 1,
                    _ => low += 1,
                }
            }
            let (firewall, filtered) = firewall_state(host);
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                host.ip,
                device_type(host),
                if firewall.is_empty() {
                    "none".to_string()
                } else {
                    format!("{firewall} ({filtered})")
                },
                open,
                high,
                medium,
                low,
                findings_by_host.get(host.ip.as_str()).copied().unwrap_or(0),
                if risks(host).is_empty() {
                    "-".to_string()
                } else {
                    risks(host).join(", ")
                }
            ));
        }

        let identified = coverage
            .iter()
            .filter(|row| row["identified"].as_u64().unwrap_or(0) > 0)
            .count();
        md.push_str(&format!(
            "\nService identification: **{identified} / {}** open ports have a known service.\n",
            coverage.len()
        ));
        md.push_str("\n## Per-port coverage\n\n");
        md.push_str("| Host | Port | Proto | Service | Identified | Safe | Ran | Confirmed | Negative | Opaque | Manual | Status |\n");
        md.push_str("|---|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|\n");
        for row in &coverage {
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                row["ip"].as_str().unwrap_or(""),
                row["port"].as_i64().unwrap_or(0),
                row["proto"].as_str().unwrap_or("tcp"),
                row["service"].as_str().unwrap_or(""),
                row["identified"].as_u64().unwrap_or(0),
                row["safe"].as_u64().unwrap_or(0),
                row["safe_ran"].as_u64().unwrap_or(0),
                row["confirmed"].as_u64().unwrap_or(0),
                row["negative"].as_u64().unwrap_or(0),
                row["opaque"].as_u64().unwrap_or(0),
                row["manual"].as_u64().unwrap_or(0),
                row["status"].as_str().unwrap_or("")
            ));
        }
        md.push('\n');
    }

    if mode != ReportMode::Tests {
        md.push_str("\n## Findings\n\n");
        if actionable_findings.is_empty() {
            md.push_str("No actionable findings yet.\n\n");
        } else {
            for finding in &actionable_findings {
                let endpoint = finding_endpoint(finding);
                md.push_str(&format!(
                    "### [{}] {} - `{}` ({})\n\n",
                    finding.severity, finding.title, endpoint, finding.status
                ));
                if !finding.service.is_empty() {
                    md.push_str(&format!("- Service: `{}`\n", finding.service));
                }
                if !finding.check_id.is_empty() {
                    md.push_str(&format!("- Check: `{}`\n", finding.check_id));
                }
                if !finding.confidence.is_empty() {
                    md.push_str(&format!("- Confidence: {}\n", finding.confidence));
                }
                if !finding.summary.is_empty() {
                    md.push_str(&format!("- Summary: {}\n", finding.summary));
                }
                md.push_str(&format!("\n{}\n\n", finding.evidence));
                if !finding.remediation.is_empty() {
                    md.push_str(&format!("- Remediation: {}\n\n", finding.remediation));
                }
            }
        }
    }

    if mode != ReportMode::Findings {
        md.push_str("\n## Observations\n\n");
        if observations.is_empty() {
            md.push_str("No observations.\n\n");
        } else {
            for finding in &observations {
                md.push_str(&format!(
                    "- `{}` — {} ({}, {})\n",
                    finding_endpoint(finding),
                    finding.title,
                    finding.severity,
                    finding.status
                ));
            }
            md.push('\n');
        }
    }

    if mode != ReportMode::Findings {
        let cell = |value: &str| value.replace('|', "\\|").replace('\n', " ");
        let mut hypothesis_counts: std::collections::HashMap<(String, i32), usize> =
            std::collections::HashMap::new();
        for hypothesis in &hypotheses {
            if hypothesis.port > 0 {
                *hypothesis_counts
                    .entry((hypothesis.host.clone(), hypothesis.port as i32))
                    .or_default() += 1;
            }
        }
        md.push_str("## Devices\n\n");
        for host in &hosts {
            let (firewall, filtered) = firewall_state(host);
            md.push_str(&format!(
                "### `{}` - {}{}\n\n",
                host.ip,
                if host.names.is_empty() {
                    "no name".to_string()
                } else {
                    host.names.join(", ")
                },
                if host.excluded { " (excluded)" } else { "" }
            ));
            let host_hypotheses = hypotheses
                .iter()
                .filter(|hypothesis| hypothesis.host == host.ip)
                .count();
            md.push_str(&format!(
                "- Type: {} | OS: {} | Vendor: {} | Firewall: {} | Hypotheses: {}\n\n",
                device_type(host),
                if host.os.is_empty() {
                    "no OS hint".to_string()
                } else {
                    host.os.clone()
                },
                if host.vendor.is_empty() {
                    "no vendor".to_string()
                } else {
                    host.vendor.clone()
                },
                if firewall.is_empty() {
                    "none observed".to_string()
                } else {
                    format!("{firewall} ({filtered} filtered)")
                },
                host_hypotheses
            ));
            let services: Vec<&ServiceEvidence> = open_services(host).collect();
            if services.is_empty() {
                md.push_str("No open services.\n\n");
                continue;
            }
            md.push_str("| Port | Service | Product | Version | CPE | Hypotheses | Method |\n");
            md.push_str("|---:|---|---|---|---|---:|---|\n");
            for service in services {
                let count = hypothesis_counts
                    .get(&(host.ip.clone(), service.port))
                    .copied()
                    .unwrap_or(0);
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} | {} |\n",
                    service.port,
                    cell(&service.service),
                    cell(&service.product),
                    cell(&service.version),
                    cell(&service.cpe.join(", ")),
                    count,
                    if service.method.is_empty() {
                        "catalog".to_string()
                    } else {
                        cell(&service.method)
                    }
                ));
            }
            md.push('\n');
        }
        md.push_str("\n## Hypotheses\n\n");
        for row in &hypotheses {
            md.push_str(&format!(
                "- [{} / {}] {} (`{}`) - {}\n",
                row.severity, row.status, row.claim, row.host, row.check_action
            ));
            if !row.check_result.is_empty() {
                md.push_str(&format!(
                    "  - Last check: {}\n",
                    clip(&row.check_result, 300)
                ));
            }
        }
        md.push_str("\n## Authorization and audit\n\n");
        md.push_str(&format!(
            "- Authorization in force: {}\n",
            if engagement.authorization.trim().is_empty() {
                "**not recorded**".to_string()
            } else {
                engagement.authorization.clone()
            }
        ));
        if audit.is_empty() {
            md.push_str("- No audit events recorded.\n");
        } else {
            md.push_str("\n| When | Event | Actor | Detail |\n");
            md.push_str("|---|---|---|---|\n");
            for event in &audit {
                let cell = |value: &str| value.replace('|', "\\|").replace('\n', " ");
                md.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    cell(&event.created_at),
                    cell(&event.kind),
                    cell(&event.actor),
                    cell(&event.detail_json),
                ));
            }
            md.push('\n');
        }
        md.push_str("\n## Check audit\n\n");
        if checks.is_empty() {
            md.push_str("No checks executed.\n");
        } else {
            for check in &checks {
                md.push_str(&format!(
                    "- {} | `{}` | {} | {} | {} | authorized by {}\n",
                    check.started_at,
                    check.action,
                    check.status,
                    check.host,
                    check.command,
                    if check.actor.is_empty() {
                        "operator"
                    } else {
                        check.actor.as_str()
                    }
                ));
            }
        }

        md.push_str("\n## Method chain\n\n");
        for row in &coverage {
            let ip = row["ip"].as_str().unwrap_or("");
            let port = row["port"].as_i64().unwrap_or(0);
            md.push_str(&format!(
                "### `{}:{}` — {}\n\n",
                ip,
                port,
                row["service"].as_str().unwrap_or("")
            ));
            let mut any = false;
            for hypothesis in hypotheses.iter().filter(|hypothesis| {
                hypothesis.host == ip && hypothesis.port == port && hypothesis.check_class == "safe"
            }) {
                any = true;
                let result =
                    serde_json::from_str::<Value>(&hypothesis.check_result).unwrap_or(Value::Null);
                let verdict = result["verdict"]
                    .as_str()
                    .unwrap_or(hypothesis.check_status.as_str());
                let summary = result["summary"].as_str().unwrap_or("");
                md.push_str(&format!(
                    "- `{}` → **{}** — {}\n",
                    hypothesis.check_id, verdict, summary
                ));
            }
            if !any {
                md.push_str("- No safe method has run on this port.\n");
            }
            md.push_str(&format!(
                "- Manual/other rows: {}\n\n",
                row["manual"].as_u64().unwrap_or(0)
            ));
        }
    }

    Response {
        status: 200,
        content_type: "text/markdown; charset=utf-8",
        headers: vec![(
            "Content-Disposition",
            format!(
                "attachment; filename=\"vapt-{}-{}.md\"",
                engagement.id,
                mode.label()
            ),
        )],
        body: md.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn scope_store() -> (TestDir, Store) {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let stamp = now_rfc3339_nano();
        let run = jsscan_store::netvapt::NetRun::queued(
            "run1",
            "192.168.1.0/24",
            "eth0",
            false,
            "netprobe",
            "probe",
        );
        store.create_net_run(&run).expect("run");
        // A run produces no hosts by itself; the scope tests only need the
        // engagement row, which create_for_run writes.
        let _ = stamp;
        (dir, store)
    }

    #[test]
    fn an_out_of_scope_check_is_refused_and_audited() {
        let (_dir, store) = scope_store();
        let (engagement, _, _, _) =
            create_for_run(&store, "run1", "signed policy", "").expect("create");
        // Narrow the scope to a different network: the engagement CIDR's hosts
        // are now out of scope.
        store
            .set_engagement_scope(
                &engagement.id,
                r#"{"cidrs":["192.168.99.0/24"]}"#,
                "operator",
            )
            .expect("scope");
        let stamp = now_rfc3339_nano();
        let hypothesis = Hypothesis {
            id: "h1".into(),
            engagement_id: engagement.id.clone(),
            host: "192.168.1.10".into(),
            claim: "check".into(),
            rationale: "why".into(),
            confidence: "medium".into(),
            severity: "high".into(),
            status: "proposed".into(),
            fingerprint: "fp1".into(),
            check_action: "nmap".into(),
            created_at: stamp.clone(),
            updated_at: stamp,
            port: 445,
            proto: "tcp".into(),
            service: "microsoft-ds".into(),
            check_id: "service-connect".into(),
            check_class: "safe".into(),
            check_status: "none".into(),
            check_result: String::new(),
        };
        store.add_hypothesis(&hypothesis).expect("hypothesis");
        // The host must be a known device of the engagement for the earlier
        // 400 check to pass, so add it as a discovered host on the run.
        store
            .add_net_host(&jsscan_store::netvapt::NetHost {
                run_id: "run1".into(),
                ip: "192.168.1.10".into(),
                mac: String::new(),
                vendor: String::new(),
                hostnames: String::new(),
                os_hint: String::new(),
                ttl: 0,
                sources: String::new(),
                identity: String::new(),
                excluded: false,
            })
            .expect("host");

        let response = run_check(Some(&store), &engagement.id, "h1");
        assert_eq!(
            response.status, 403,
            "the scope gate refuses before any packet is sent"
        );
        let events = store.audit_events(&engagement.id).expect("events");
        assert!(
            events.iter().any(|event| event.kind == "check_refused"),
            "the refusal is audited: {events:?}"
        );
        assert!(
            store
                .engagement_checks(&engagement.id, 10)
                .expect("checks")
                .is_empty(),
            "a refused check writes no check row"
        );
    }

    #[test]
    fn clearing_the_authorization_stops_the_chain_worker() {
        let (_dir, store) = scope_store();
        let (engagement, _, _, _) =
            create_for_run(&store, "run1", "signed policy", "").expect("create");
        store
            .set_engagement_authorization(&engagement.id, "")
            .expect("clear");

        // assess must park, not spawn.
        let response = assess(Some(&store), &engagement.id, false);
        assert_eq!(response.status, 202);
        let progress = assess_progress(&engagement.id).expect("progress");
        assert_eq!(progress["phase"], "awaiting_authorization");
    }

    #[test]
    fn setting_the_authorization_with_a_scope_stores_both_and_audits_them() {
        let (_dir, store) = scope_store();
        let (engagement, _, _, _) = create_for_run(&store, "run1", "", "").expect("create");
        let request = Request::new("POST", "/").with_body(
            json!({
                "authorization": "policy v2",
                "authorized_by": "alice",
                "scope": { "hosts": ["192.168.1.10"], "excluded": ["192.168.1.20"] },
            })
            .to_string()
            .into_bytes(),
        );
        let response = set_authorization(Some(&store), &engagement.id, &request);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );

        let stored = store
            .get_engagement(&engagement.id)
            .expect("get")
            .expect("found");
        assert_eq!(stored.authorization, "policy v2");
        let stored_scope: serde_json::Value =
            serde_json::from_str(&stored.scope_json).expect("scope json");
        assert_eq!(
            stored_scope,
            serde_json::json!({"cidrs":[],"hosts":["192.168.1.10"],"excluded":["192.168.1.20"]})
        );
        let events = store.audit_events(&engagement.id).expect("events");
        assert!(events.iter().any(|event| event.kind == "authorization_set"));
        assert!(events.iter().any(|event| event.kind == "scope_set"));
        assert!(
            events.iter().any(|event| event.actor == "alice"),
            "the actor who set it is recorded: {events:?}"
        );
    }

    #[test]
    fn an_invalid_scope_is_a_400_and_writes_nothing() {
        let (_dir, store) = scope_store();
        let (engagement, _, _, _) = create_for_run(&store, "run1", "", "").expect("create");
        let request = Request::new("POST", "/")
            .with_body(json!({ "cidrs": ["8.8.8.0/24"] }).to_string().into_bytes());
        let response = set_scope(Some(&store), &engagement.id, &request);
        assert_eq!(response.status, 400);
        assert_eq!(
            store
                .get_engagement(&engagement.id)
                .expect("get")
                .expect("found")
                .scope_json,
            ""
        );
    }

    #[test]
    fn the_audit_csv_escapes_formula_cells() {
        let (_dir, store) = scope_store();
        let (engagement, _, _, _) = create_for_run(&store, "run1", "", "").expect("create");
        store
            .set_engagement_authorization(&engagement.id, "=2+2")
            .expect("auth");
        let response = audit_csv(Some(&store), &engagement.id);
        assert_eq!(response.status, 200);
        let csv = String::from_utf8_lossy(&response.body);
        assert!(csv.starts_with("created_at,kind,actor,detail\n"), "{csv}");
        assert!(csv.contains("authorization_set"), "{csv}");
        // The detail cell is a JSON string, so its quotes are doubled inside
        // the CSV cell; the formula guard only fires when a cell's whole
        // content starts with =, +, - or @, so there must be no bare
        // "=2+2" cell in any row.
        for line in csv.lines().skip(1) {
            assert!(
                !line.contains("\",\"=2+2\""),
                "a bare formula cell must not appear: {csv}"
            );
        }
    }

    #[test]
    fn mobile_fingerprint_uses_names_and_lockdownd() {
        let named = HostEvidence {
            names: vec!["iPhone-de-Neeraj".to_string()],
            ..Default::default()
        };
        assert_eq!(device_type(&named), "mobile");

        let mut locked = HostEvidence::default();
        locked.services.insert(
            62078,
            ServiceEvidence {
                port: 62078,
                state: "open".to_string(),
                ..Default::default()
            },
        );
        assert_eq!(device_type(&locked), "mobile");

        let laptop = HostEvidence {
            names: vec!["macbook-pro".to_string()],
            vendor: "Apple, Inc.".to_string(),
            ..Default::default()
        };
        assert_eq!(device_type(&laptop), "workstation");
    }

    fn host_with_ports(ports: &[(i32, &str)]) -> HostEvidence {
        let mut host = HostEvidence::default();
        for (port, service) in ports {
            host.services.insert(
                *port,
                ServiceEvidence {
                    port: *port,
                    state: "open".to_string(),
                    service: service.to_string(),
                    ..Default::default()
                },
            );
        }
        host
    }

    #[test]
    fn published_identity_can_classify_without_a_name() {
        let camera = HostEvidence {
            identity: vec!["mdns:model=IP Camera".to_string()],
            ..Default::default()
        };
        assert_eq!(device_type(&camera), "camera");

        let printer = HostEvidence {
            identity: vec!["mdns:model=Laser Printer 9000".to_string()],
            ..Default::default()
        };
        assert_eq!(device_type(&printer), "printer");
    }

    #[test]
    fn a_vendor_alone_is_a_network_device_not_a_router() {
        let tp_link = HostEvidence {
            vendor: "TP-Link Systems Inc.".to_string(),
            ..Default::default()
        };
        assert_eq!(device_type(&tp_link), "network device");
        assert_eq!(device_confidence(&tp_link), "low");

        let named = HostEvidence {
            names: vec!["fritz.box".to_string()],
            vendor: "TP-Link Systems Inc.".to_string(),
            ..Default::default()
        };
        assert_eq!(device_type(&named), "router");
        assert_eq!(device_confidence(&named), "high");
    }

    #[test]
    fn honeypot_signals_flag_contradictions_without_claiming_proof() {
        let mut suspect = host_with_ports(&[
            (22, "ssh"),
            (80, "http"),
            (443, "https"),
            (445, "microsoft-ds"),
            (3389, "ms-wbt-server"),
        ]);
        suspect.mac = "00:0c:29:aa:bb:cc".to_string();
        let signals = device_signals(&suspect);
        assert!(signals
            .iter()
            .any(|signal| signal.contains("all probed ports open")));
        assert!(signals.iter().any(|signal| signal.contains("virtual MAC")));
        assert!(possible_honeypot(&signals), "two signals raise the warning");
    }

    fn test_hypothesis(port: i64, status: &str, check_status: &str) -> Hypothesis {
        Hypothesis {
            id: format!("hyp-{port}-{status}-{check_status}"),
            engagement_id: "eng".to_string(),
            host: "192.168.1.10".to_string(),
            claim: "claim".to_string(),
            rationale: String::new(),
            confidence: "medium".to_string(),
            severity: "high".to_string(),
            status: status.to_string(),
            fingerprint: format!("fp-{port}"),
            check_action: "check".to_string(),
            created_at: String::new(),
            updated_at: String::new(),
            port,
            proto: "tcp".to_string(),
            service: "http".to_string(),
            check_id: "check".to_string(),
            check_class: "safe".to_string(),
            check_status: check_status.to_string(),
            check_result: String::new(),
        }
    }

    #[test]
    fn the_graph_counts_facts_tests_and_the_runnable_edge() {
        let mut host = host_with_ports(&[(80, "http")]);
        host.ip = "192.168.1.10".to_string();
        let pending = test_hypothesis(80, "proposed", "none");
        let dismissed = test_hypothesis(80, "dismissed", "none");
        let failed = test_hypothesis(80, "proposed", "error");
        let graph = graph_view(
            &[host],
            &[pending, dismissed, failed],
            &CohortReport::default(),
            false,
        );
        assert_eq!(graph["tests"].as_u64(), Some(3));
        assert_eq!(graph["terminal"].as_u64(), Some(2));
        assert_eq!(graph["runnable"].as_u64(), Some(1));
        assert_eq!(graph["stop_reason"].as_str(), Some(""));
        assert!(graph["next"].is_object());
    }

    #[test]
    fn the_graph_stops_for_the_operator_no_edge_or_budget() {
        assert_eq!(
            graph_stop_reason(0, 1, false),
            "no edge can change the answer"
        );
        assert_eq!(graph_stop_reason(0, 0, false), "no runnable edge");
        assert_eq!(graph_stop_reason(1, 1, true), "operator stopped");
        assert!(graph_stop_reason(GRAPH_BUDGET + 1, 0, false).starts_with("budget:"));
    }

    #[test]
    fn smb_readonly_understands_share_and_signing_evidence() {
        let shares = "Sharename       Type      Comment\n--------       ----      -------\nIPC$            IPC       Remote IPC\nC$              Disk      Default share";
        let null = interpret_smb("AuthN — null session to IPC$", shares);
        assert_eq!(null.verdict, "confirmed");
        assert_eq!(null.severity, "high");

        let anonymous = interpret_smb(
            "AuthN — null session to IPC$",
            "Anonymous login successful\nNT_STATUS_ACCESS_DENIED listing \\*",
        );
        assert_eq!(anonymous.verdict, "confirmed");

        let denied = interpret_smb(
            "AuthN — null session to IPC$",
            "session setup failed: NT_STATUS_ACCESS_DENIED",
        );
        assert_eq!(denied.verdict, "negative");

        let dialect = interpret_smb(
            "Discovery — SMB2/3 dialect ceiling",
            "| smb-protocols:\n|   dialects:\n|     2.0.2\n|_    3.1.1",
        );
        assert_eq!(dialect.verdict, "negative");

        let signing = interpret_smb(
            "Configuration — SMB1 signing (legacy) state",
            "message_signing: disabled",
        );
        assert_eq!(signing.verdict, "confirmed");

        let empty = "Sharename Type Comment\n--------- ---- -------\n[smbclient IPC$]\nAnonymous login successful\nNT_STATUS_ACCESS_DENIED listing \\*";
        let enumeration = interpret_smb("Discovery — share enumeration", empty);
        assert_eq!(enumeration.verdict, "negative");
        let administrative = interpret_smb("Discovery — hidden and administrative shares", empty);
        assert_eq!(administrative.verdict, "negative");
    }

    #[test]
    fn rpcdump_metadata_declares_its_requirement_and_unlock() {
        let row = method_row("msrpc-rpcdump").expect("rpcdump row");
        assert_eq!(row.requires.trim(), "port:135");
        assert_eq!(row.unlocks.trim(), "dynamic-service");
        let facts = BTreeSet::from(["port:135".to_string()]);
        assert!(requires_met(Some(row), &facts));
        assert!(!requires_met(Some(row), &BTreeSet::new()));
    }

    #[test]
    fn report_mode_parses_the_three_modes() {
        let request = |value: &str| crate::Request {
            method: "GET".to_string(),
            path: "/".to_string(),
            params: Vec::new(),
            body: Vec::new(),
            query: vec![("mode".to_string(), value.to_string())],
            headers: Vec::new(),
        };
        assert_eq!(report_mode(&request("findings")), ReportMode::Findings);
        assert_eq!(report_mode(&request("tests")), ReportMode::Tests);
        assert_eq!(report_mode(&request("full")), ReportMode::Full);
        assert_eq!(report_mode(&request("anything")), ReportMode::Full);
    }

    #[test]
    fn rpcdump_reads_endpoints_hostname_and_coercion() {
        let output = "UUID    : 12340000-0000-0000-0000-000000000000 v1.0 Test\nBindings:\n          ncacn_ip_tcp:192.168.1.3[49664]\n          ncacn_np:\\\\DAITO[\\pipe\\lsass]\n          ncacn_np:\\\\DAITO[\\pipe\\spoolss]";
        let outcome = interpret("msrpc-rpcdump", 135, output);
        assert_eq!(outcome.verdict, "confirmed");
        assert_eq!(outcome.severity, "high");
        assert_eq!(outcome.details["hostname"], "DAITO");
        assert_eq!(outcome.details["coercion"], true);
        assert_eq!(outcome.details["dynamic_ports"][0], 49664);
    }

    #[test]
    fn safe_nse_vulnerable_output_becomes_a_finding() {
        let vulnerable = interpret(
            "service-exposed",
            135,
            "Nmap scan report for 192.168.1.3\n| smb-vuln-ms17-010:\n|   State: VULNERABLE",
        );
        assert_eq!(vulnerable.verdict, "confirmed");
        let clean = interpret(
            "service-exposed",
            135,
            "Nmap scan report for 192.168.1.3\n| smb-vuln-ms17-010:\n|   State: NOT VULNERABLE",
        );
        assert_eq!(clean.verdict, "inconclusive");
    }

    #[test]
    fn the_false_positive_gate_rejects_a_stale_version_lead() {
        let mut host = host_with_ports(&[(445, "microsoft-ds")]);
        host.ip = "192.168.1.10".to_string();
        let mut lead = test_hypothesis(445, "proposed", "none");
        lead.check_class = "version".to_string();
        lead.check_id.clear();
        lead.claim = "Apache HTTP Server may match CVE-2021-41773 / CVE-2021-42013".to_string();
        assert!(false_positive_reason(&lead, &[host.clone()]).is_some());

        let mut manual = test_hypothesis(445, "proposed", "none");
        manual.check_class = "manual".to_string();
        manual.check_id.clear();
        assert!(false_positive_reason(&manual, &[host]).is_none());
    }

    #[test]
    fn probe_score_prefers_uncertainty_severity_and_rarity() {
        assert!(
            probe_score("low", "high", false, false, 0, 0)
                > probe_score("high", "low", false, false, 0, 0)
        );
        assert_eq!(
            probe_score("low", "high", true, false, 0, 0),
            probe_score("low", "high", false, false, 0, 0) + 2
        );
        assert_eq!(
            probe_score("low", "high", false, true, 0, 0),
            probe_score("low", "high", false, false, 0, 0) + 1
        );
        assert_eq!(
            probe_score("medium", "medium", false, false, 1, 0),
            probe_score("medium", "medium", false, false, 0, 0) + 1
        );
        assert_eq!(
            probe_score("medium", "medium", false, false, 0, 1),
            probe_score("medium", "medium", false, false, 0, 0) - 1
        );
    }

    #[test]
    fn a_stale_http_date_is_a_clock_skew_signal_but_not_a_verdict() {
        let mut host = host_with_ports(&[(80, "http")]);
        host.services.get_mut(&80).expect("service").extrainfo =
            "HTTP/1.1 200 OK · date: Wed, 21 Oct 2015 07:28:00 GMT".to_string();
        let signals = device_signals(&host);
        assert!(signals
            .iter()
            .any(|signal| signal.starts_with("clock skew")));
        assert_eq!(honeypot_score(&signals), 2);
        assert!(!possible_honeypot(&signals));
    }

    #[test]
    fn the_honeypot_score_weights_stronger_contradictions() {
        let signals = vec![
            "virtual MAC (hypervisor OUI)".to_string(),
            "clock skew: HTTP Date year 2015 vs local 2026".to_string(),
        ];
        assert_eq!(honeypot_score(&signals), 4);
        assert!(possible_honeypot(&signals));
    }

    #[test]
    fn a_shared_odd_service_fingerprint_is_a_cluster_signal() {
        let hosts: Vec<HostEvidence> = (0..3)
            .map(|index| {
                let mut host = host_with_ports(&[(1234, "custom-a"), (5555, "custom-b")]);
                host.ip = format!("192.168.1.{}", 10 + index);
                host
            })
            .collect();
        let clusters = cluster_signals(&hosts);
        assert!(clusters
            .values()
            .flatten()
            .any(|signal| signal.contains("service fingerprint shared by 3 hosts")));
    }

    #[test]
    fn a_shared_common_fingerprint_is_a_fleet_not_a_honeypot() {
        // Four TP-Link mesh nodes exposing the same web management ports are a
        // normal fleet; flagging them would train the operator to ignore alerts.
        let hosts: Vec<HostEvidence> = (0..4)
            .map(|index| {
                let mut host = host_with_ports(&[(80, "http"), (443, "https")]);
                host.ip = format!("192.168.1.{}", 2 + index);
                host.vendor = "TP-Link Systems Inc.".to_string();
                host.os = "Linux/Unix".to_string();
                host
            })
            .collect();
        assert!(cluster_signals(&hosts).is_empty());
        for host in &hosts {
            assert_eq!(device_type(host), "network device");
            assert_eq!(device_confidence(host), "medium");
            assert!(!possible_honeypot(&device_signals(host)));
        }
    }

    #[test]
    fn a_cohort_flags_a_rare_port_but_not_the_fleet() {
        let mut hosts: Vec<HostEvidence> = (0..3)
            .map(|index| {
                let mut host = host_with_ports(&[(80, "http"), (443, "https")]);
                host.ip = format!("192.168.1.{}", 10 + index);
                host.vendor = "TP-Link".to_string();
                host
            })
            .collect();
        let mut odd = host_with_ports(&[(80, "http"), (443, "https"), (445, "smb")]);
        odd.ip = "192.168.1.20".to_string();
        odd.vendor = "TP-Link".to_string();
        hosts.push(odd);

        let report = cohort_analysis(&hosts);
        let cohort = report
            .by_ip
            .get("192.168.1.20")
            .expect("the odd host is still in the cohort");
        assert_eq!(cohort.members.len(), 4);
        assert!(cohort
            .outliers
            .iter()
            .any(|outlier| outlier.contains("445/smb")));
        assert!(report.signals.contains_key("192.168.1.20"));
        assert!(!report.signals.contains_key("192.168.1.10"));
    }

    #[test]
    fn two_similar_hosts_are_not_a_cohort() {
        let hosts: Vec<HostEvidence> = (0..2)
            .map(|index| {
                let mut host = host_with_ports(&[(80, "http"), (443, "https")]);
                host.ip = format!("192.168.1.{}", 10 + index);
                host
            })
            .collect();
        let report = cohort_analysis(&hosts);
        assert!(report.by_ip.is_empty());
        assert!(report.signals.is_empty());
    }

    #[test]
    fn published_identity_can_form_a_cohort_without_shared_ports() {
        let mut hosts: Vec<HostEvidence> = (0..3)
            .map(|index| {
                let mut host = host_with_ports(&[(80, "http")]);
                host.ip = format!("192.168.1.{}", 10 + index);
                host.identity = vec!["mdns:model=IP Camera".to_string()];
                host
            })
            .collect();
        let mut printer = host_with_ports(&[(80, "http")]);
        printer.ip = "192.168.1.20".to_string();
        printer.identity = vec!["mdns:model=Laser Printer".to_string()];
        hosts.push(printer);

        let report = cohort_analysis(&hosts);
        let camera = report
            .by_ip
            .get("192.168.1.10")
            .expect("cameras form a cohort");
        assert_eq!(camera.members.len(), 3);
        assert!(camera
            .shared
            .iter()
            .any(|feature| feature.contains("model:ip camera")));
        assert!(!report.by_ip.contains_key("192.168.1.20"));
        assert!(report.signals.is_empty());
    }

    #[test]
    fn the_version_label_uses_product_and_version_not_the_service_name() {
        let openssh = ServiceEvidence {
            port: 22,
            service: "ssh".to_string(),
            product: "OpenSSH".to_string(),
            version: "8.9p1".to_string(),
            extrainfo: "Ubuntu 3ubuntu0.1".to_string(),
            ..Default::default()
        };
        assert_eq!(version_label(&openssh), "OpenSSH 8.9p1 Ubuntu 3ubuntu0.1");
        assert!(
            crate::knowledge::match_lead(&version_label(&openssh)).is_some(),
            "a lead must fire from product/version, not from the bare service name"
        );

        let bare = ServiceEvidence {
            port: 21,
            service: "vsftpd".to_string(),
            version: "2.3.4".to_string(),
            ..Default::default()
        };
        assert_eq!(version_label(&bare), "vsftpd 2.3.4");
    }

    #[test]
    fn device_class_uses_services_names_and_vendor() {
        let printer = host_with_ports(&[(9100, "jetdirect")]);
        assert_eq!(device_type(&printer), "printer");

        let camera = host_with_ports(&[(554, "rtsp")]);
        assert_eq!(device_type(&camera), "camera");

        let nas = HostEvidence {
            names: vec!["diskstation".to_string()],
            ..host_with_ports(&[(445, "microsoft-ds")])
        };
        assert_eq!(device_type(&nas), "nas");

        let router = HostEvidence {
            names: vec!["fritz.box".to_string()],
            ..Default::default()
        };
        assert_eq!(device_type(&router), "router");

        let windows = host_with_ports(&[(445, "microsoft-ds"), (3389, "ms-wbt-server")]);
        assert_eq!(device_type(&windows), "windows");

        let server = host_with_ports(&[(80, "http"), (443, "https"), (22, "ssh")]);
        assert_eq!(device_type(&server), "server");
    }

    #[test]
    fn firewall_state_distinguishes_filtered_from_mixed() {
        let mut mixed = HostEvidence::default();
        mixed.services.insert(
            80,
            ServiceEvidence {
                port: 80,
                state: "open".to_string(),
                ..Default::default()
            },
        );
        mixed.services.insert(
            443,
            ServiceEvidence {
                port: 443,
                state: "filtered".to_string(),
                ..Default::default()
            },
        );
        assert_eq!(firewall_state(&mixed), ("partially-filtered", 1));

        let mut blind = HostEvidence::default();
        blind.services.insert(
            445,
            ServiceEvidence {
                port: 445,
                state: "filtered".to_string(),
                ..Default::default()
            },
        );
        assert_eq!(firewall_state(&blind), ("filtered", 1));
        assert_eq!(firewall_state(&HostEvidence::default()), ("", 0));
    }

    #[test]
    fn signing_not_required_confirms_the_finding() {
        let outcome = interpret(
            "smb-signing",
            445,
            "| smb2-security-mode:\n|   3.1.1:\n|_    Message signing enabled but not required",
        );
        assert_eq!(outcome.verdict, "confirmed");
        assert_eq!(outcome.severity, "high");
        assert!(!outcome.remediation.is_empty());
    }

    #[test]
    fn signing_required_dismisses_the_hypothesis() {
        let outcome = interpret(
            "smb-signing",
            445,
            "|   3.1.1:\n|_    Message signing enabled and required",
        );
        assert_eq!(outcome.verdict, "negative");
    }

    #[test]
    fn redis_pong_confirms_the_finding() {
        let outcome = interpret("redis-open", 6379, "+PONG\r\nredis_version:7.2.4\r\n");
        assert_eq!(outcome.verdict, "confirmed");
        assert_eq!(outcome.severity, "critical");
    }

    #[test]
    fn smbv1_dialects_without_v1_are_negative() {
        let outcome = interpret(
            "smbv1",
            445,
            "| smb-protocols:\n|   dialects:\n|     2.0.2\n|     3.1.1",
        );
        assert_eq!(outcome.verdict, "negative");
    }

    #[test]
    fn tls_details_read_subject_issuer_and_expiry() {
        let details = tls_details(
            "| Subject: commonName=app.example.com\n| Issuer: commonName=Example CA\n| Not valid after: 2026-12-01T00:00:00",
        );
        assert_eq!(details["subject"], "commonName=app.example.com");
        assert_eq!(details["issuer"], "commonName=Example CA");
        assert_eq!(details["not_after"], "2026-12-01T00:00:00");
    }

    #[test]
    fn http_details_read_server_and_title() {
        let details =
            http_details("HTTP/1.1 200 OK\nServer: nginx/1.24.0\n|_http-title: Admin portal");
        assert_eq!(details["server"], "nginx/1.24.0");
        assert_eq!(details["title"], "Admin portal");
    }

    #[test]
    fn tls_details_read_subject_issuer_and_expiry_from_showcerts() {
        let details = tls_details(
            "subject=CN = app.example.com\nissuer=C = US, O = Example CA\n* Not valid before: 2026-11-06 12:00:00\n* Not valid after: 2026-12-01T00:00:00\n",
        );
        assert_eq!(details["subject"], "CN = app.example.com", "{details}");
        assert_eq!(details["issuer"], "C = US, O = Example CA", "{details}");
        assert_eq!(details["not_after"], "2026-12-01T00:00:00", "{details}");
    }

    fn engagement_with_ports(ports: &[(i64, &str, &str)]) -> (TestDir, Store, Engagement) {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let run = jsscan_store::netvapt::NetRun::queued(
            "run1",
            "192.168.1.0/24",
            "eth0",
            false,
            "netprobe",
            "probe",
        );
        store.create_net_run(&run).expect("run");
        let (engagement, _, _, _) =
            create_for_run(&store, "run1", "signed policy", "").expect("create");
        store
            .add_net_host(&jsscan_store::netvapt::NetHost {
                run_id: "run1".into(),
                ip: "192.168.1.10".into(),
                ..Default::default()
            })
            .expect("host");
        for (port, service, product) in ports {
            store
                .add_net_port(&jsscan_store::netvapt::NetPort {
                    run_id: "run1".into(),
                    ip: "192.168.1.10".into(),
                    port: *port,
                    proto: "tcp".into(),
                    state: "open".into(),
                    service: (*service).to_string(),
                    product: (*product).to_string(),
                    ..Default::default()
                })
                .expect("port");
        }
        (dir, store, engagement)
    }

    #[test]
    fn an_identified_port_does_not_get_the_generic_stub() {
        // 445 is named by the version pass; 5040 is a bare listener.
        let (_dir, store, engagement) = engagement_with_ports(&[
            (445, "microsoft-ds", "Microsoft Windows SMB"),
            (5040, "", ""),
        ]);
        analyze_engagement(&store, &engagement, &std::collections::HashSet::new())
            .expect("analyze");
        let rows = store.hypotheses(&engagement.id).expect("hypotheses");
        let generic: Vec<&Hypothesis> = rows
            .iter()
            .filter(|row| row.check_id == GENERIC_RULE_ID)
            .collect();
        assert_eq!(generic.len(), 1, "{generic:?}");
        assert_eq!(generic[0].port, 5040);
        assert!(
            generic[0].claim.contains("Unidentified"),
            "{}",
            generic[0].claim
        );
        assert!(
            !rows
                .iter()
                .any(|row| row.port == 445 && row.check_id == GENERIC_RULE_ID),
            "445 was identified, so it needs no stub"
        );
    }

    #[test]
    fn a_port_named_only_by_its_banner_is_still_identified() {
        let (_dir, store, engagement) = engagement_with_ports(&[(5040, "", ""), (5555, "", "")]);
        store
            .add_net_port(&jsscan_store::netvapt::NetPort {
                run_id: "run1".into(),
                ip: "192.168.1.10".into(),
                port: 5555,
                proto: "tcp".into(),
                state: "open".into(),
                service: "redis".into(),
                method: "banner".into(),
                ..Default::default()
            })
            .expect("port");
        analyze_engagement(&store, &engagement, &std::collections::HashSet::new())
            .expect("analyze");
        let rows = store.hypotheses(&engagement.id).expect("hypotheses");
        let generic: Vec<&Hypothesis> = rows
            .iter()
            .filter(|row| row.check_id == GENERIC_RULE_ID)
            .collect();
        assert_eq!(generic.len(), 1, "{generic:?}");
        assert_eq!(generic[0].port, 5040);
    }

    #[test]
    fn port_coverage_counts_identified_services() {
        let mut host = host_with_ports(&[(445, "microsoft-ds")]);
        host.ip = "192.168.1.10".into();
        host.services.get_mut(&445).expect("service").product = "Microsoft Windows SMB".to_string();
        host.services.insert(
            5040,
            ServiceEvidence {
                port: 5040,
                state: "open".to_string(),
                ..Default::default()
            },
        );
        let coverage = port_coverage(&[host], &[]);
        let identified: Vec<i64> = coverage
            .iter()
            .filter(|row| row["identified"].as_u64().unwrap_or(0) > 0)
            .map(|row| row["port"].as_i64().unwrap_or(0))
            .collect();
        assert_eq!(identified, vec![445]);
        assert_eq!(coverage.len(), 2);
    }
}
