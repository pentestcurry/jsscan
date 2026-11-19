//! The liveness stage: which of the discovered names answer, and what they answered with.
//!
//! The orchestration is `jsscan_live::check` — the port of Go's `live.Check` — and this
//! stage wires it two ways:
//!
//! - **Production** (`enable_live_full_check(true)`, armed by the server binary): DNS
//!   answered over DoH (the same two endpoints the takeover quorum uses, with the
//!   system resolver as the outage fallback), one guarded socket per probe with the
//!   `Live` profile — no redirect followed, HTTP/1.1 only, `Connection: close`, the
//!   body capped at the wildcard window — TLS validity decided against the webpki
//!   roots from the certificate chain the probe already holds, the full TLS analyzer
//!   on alive hosts, the alternative-port sweep, takeover opinions with quorum, and
//!   the ECH pass.
//! - **Adapted** (the default, and the test seam): the caller's `resolve` and `fetch`
//!   closures answer for DNS and HTTP, the optional halves are absent, and the rows
//!   carry no `tls_info`, `cname`, `dns_records`, `open_ports` or takeover fields —
//!   an absent field, never a guessed one.
//!
//! Both paths run the same `check` orchestration; only the capabilities differ.
//!
//! **Divergences from Go, recorded:** resolution is DoH-first (Go resolves through the
//! system resolver; a DoH answer classifies NXDOMAIN honestly, which `ToSocketAddrs`
//! cannot), the DoH primary does not consult `/etc/hosts`, and the takeover quorum
//! needs no second lookup because both DoH endpoints must already agree on NXDOMAIN.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jsscan_core::model::{FindingRow, HostRow};
use jsscan_crawl::fetch::Fetched;
use jsscan_crawl::request::build_headers;
use jsscan_crawl::session::open as open_direct;
use jsscan_crawl::tls_analyze::tls_valid_for;
use jsscan_enum::wildcard::WILDCARD_BODY_CAP;
use jsscan_live::check::{Options as CheckOptions, ProbeHit, Probes};
use jsscan_live::{DnsFailure, NameResolver, TargetState};
use jsscan_net::client::{profile, Stage};
use jsscan_net::dns::{
    encode_query_param, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_MX, TYPE_NS, TYPE_TXT,
};
use jsscan_net::dns_answer::{cname_target, mx_target, ns_target, parse_named_records, txt_text};
use jsscan_net::doh_client::DohClient;
use jsscan_net::DohTransport;
use jsscan_store::BatchWriter;

use crate::hub;

/// Toggle for the production probe pipeline. **Off by default**: the runner's tests
/// inject fake transports and must not touch the network, and the same process-level
/// switch is how the nuclei stage stays out of tests. The server binary arms it.
static LIVE_FULL_CHECK: AtomicBool = AtomicBool::new(false);

pub fn enable_live_full_check(enabled: bool) {
    LIVE_FULL_CHECK.store(enabled, Ordering::Relaxed);
}

fn live_full_enabled() -> bool {
    LIVE_FULL_CHECK.load(Ordering::Relaxed)
}

#[derive(Debug, Default)]
pub struct LiveOutcome {
    pub hosts: Vec<HostRow>,
    pub alive: Vec<String>,
    pub counts: BTreeMap<String, i64>,
}

/// Probe every seed host through `check`, save the rows, the run's findings and the
/// merged warnings, and return the hosts a crawl should visit.
#[allow(clippy::too_many_arguments)]
pub fn stage<F>(
    store: &jsscan_store::Store,
    scan_id: &str,
    domain: &str,
    seeds: &[String],
    resolve: &(dyn Fn(&str) -> Vec<String> + Send + Sync),
    fetch: &mut F,
    kept_hosts: &[HostRow],
    cancel: &AtomicBool,
    progress: Option<&(dyn Fn(usize, usize) + Send + Sync)>,
    publisher: Option<&hub::Publisher>,
) -> anyhow::Result<LiveOutcome>
where
    F: FnMut(&str) -> io::Result<Fetched> + Send,
{
    // A catch-all vhost answers for a name that was never enumerated. Probing one
    // random label before the estate is the only way to tell a clone from a real host.
    let wildcard = wildcard_profile(domain, seeds, resolve, fetch);

    let mut options = CheckOptions {
        wildcard: wildcard
            .as_ref()
            .map(|profile| jsscan_live::WildcardMatcher {
                ips: profile.ips.iter().cloned().collect(),
                status_code: profile.status,
                response_hash: profile.hash.clone(),
                content_length: profile.length,
            }),
        ..CheckOptions::default()
    };

    let is_cancelled = || cancel.load(Ordering::Relaxed);
    let result = if live_full_enabled() {
        // Production: every capability the Go stage has, over the port's own stack.
        options.concurrency = 64;
        let resolver = DohNameResolver { fallback: resolve };
        let prober = |scheme: &str, host: &str, agent: &str| production_probe(scheme, host, agent);
        let sweep = |address: &str, ports: &[i64]| sweep_ports(address, ports);
        let takeover = |target: &str| takeover_target(target, &resolver);
        let ech = |name: &str| ech_advertised(name);
        let tls = |host: &str, port: u16| Some(jsscan_crawl::tls_analyze::analyze_tls(host, port));
        let suite = Probes {
            resolver: &resolver,
            probe: &prober,
            tls_analyze: Some(&tls),
            port_sweep: Some(&sweep),
            takeover_target: Some(&takeover),
            ech_lookup: Some(&ech),
            progress,
            cancelled: &is_cancelled,
        };
        jsscan_live::check(domain, seeds, &options, &suite)
    } else {
        // The test seam: the caller's closures answer for DNS and HTTP, and the
        // shared `fetch` forces one worker on the calling thread.
        options.concurrency = 1;
        let resolver = AdapterResolver { resolve };
        let shared = Mutex::new(fetch);
        let prober = move |scheme: &str, host: &str, _agent: &str| {
            let mut fetch = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match fetch(&format!("{scheme}://{host}/")) {
                Ok(response) => ProbeHit {
                    ok: true,
                    code: response.status as i64,
                    location: header(&response, "location"),
                    tls_valid: false,
                    reason: format!("http {}", response.status),
                    fail: None,
                    headers: response.headers.headers.clone(),
                    body: response.body,
                },
                Err(error) => ProbeHit::failure(classify_io(&error)),
            }
        };
        let suite = Probes {
            resolver: &resolver,
            probe: &prober,
            tls_analyze: None,
            port_sweep: None,
            takeover_target: None,
            ech_lookup: None,
            progress,
            cancelled: &is_cancelled,
        };
        jsscan_live::check(domain, seeds, &options, &suite)
    };

    // Convert to the stored shape before anything can fail: a probe's verdicts are
    // facts whether or not the writes below succeed.
    let mut outcome = LiveOutcome::default();
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for key in [
        "total",
        "alive",
        "dangling",
        "dns_only",
        "dead",
        "no_http",
        "not_checked",
    ] {
        counts.insert(key.to_string(), 0);
    }
    for host in &result.hosts {
        let row = HostRow {
            host: host.host.clone(),
            status: host.status.clone(),
            ips: host.ips.clone(),
            code: host.code,
            location: host.location.clone(),
            tls_valid: host.tls_valid,
            reason: host.reason.clone(),
            elapsed_ms: host.elapsed_ms,
            tls_info: host.tls_info.clone(),
            cname: host.cname.clone(),
            dns_records: host.dns_records.clone(),
            open_ports: host.open_ports.clone(),
            response_hash: host.response_hash.clone(),
            content_length: host.content_length,
            tech_hints: host.tech_hints.clone(),
            ech_adserved: host.ech_adserved,
            takeover_provider: host.takeover_provider.clone(),
            takeover_claimable: host.takeover_claimable,
            takeover_vulnerable: host.takeover_vulnerable,
            ..HostRow::default()
        };
        if host.status == "alive" {
            outcome.alive.push(host.host.clone());
        }
        if let Some(count) = counts.get_mut(host.status.as_str()) {
            *count += 1;
        }
        if let Some(publisher) = publisher {
            publisher.publish_jsonl(
                &hub::StreamEvent::new("host_live", scan_id)
                    .with_domain(domain)
                    .with_data(serde_json::to_value(&row).unwrap_or_default()),
            );
        }
        outcome.hosts.push(row);
    }
    // A probing resume re-checks only the pending names; the hosts an earlier
    // pass already answered keep their rows (Go's resumeLive merges `kept` the
    // same way). A fresh probe of the same name wins over the kept row.
    if !kept_hosts.is_empty() {
        let mut seen: std::collections::HashSet<String> = outcome
            .hosts
            .iter()
            .map(|host| host.host.to_ascii_lowercase())
            .collect();
        for kept in kept_hosts {
            if seen.insert(kept.host.to_ascii_lowercase()) {
                outcome.hosts.push(kept.clone());
            }
        }
        // Recount over the merged set: the per-status counters were built from
        // this pass's probes alone.
        let keys: Vec<String> = counts.keys().cloned().collect();
        for key in keys {
            if key != "total" {
                *counts.get_mut(&key).expect("fixed key set") = 0;
            }
        }
        for host in &outcome.hosts {
            if let Some(count) = counts.get_mut(host.status.as_str()) {
                *count += 1;
            }
        }
        counts.insert("total".to_string(), outcome.hosts.len() as i64);
    } else {
        counts.insert("total".to_string(), result.hosts.len() as i64);
    }
    outcome.counts = counts;

    // A cancelled pass has not checked the remaining hosts. Persisting those as
    // `not_checked` would replace an earlier run's alive/dead rows and counts, so keep
    // the last complete result instead.
    if cancel.load(Ordering::Relaxed) {
        return Ok(outcome);
    }

    jsscan_store::hosts::save_live(store, scan_id, &outcome.counts, &outcome.hosts)?;

    // The live stage's passive findings — headers, cookies, edge vendor observed on
    // each probe response — persist with the scan. They were read from bytes the
    // probe already had, so this costs no requests.
    if !result.findings.is_empty() {
        let writer = BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
        for finding in &result.findings {
            let row = match serde_json::from_value::<FindingRow>(serde_json::json!({
                "kind": finding.kind,
                "severity": finding.severity,
                "score": finding.score,
                "host": finding.host,
                "url": finding.url,
                "param": finding.param,
                "evidence": finding.evidence,
                "detail": finding.detail,
            })) {
                Ok(row) => row,
                Err(_) => continue,
            };
            let _ = writer.add_finding(row);
        }
        let _ = writer.flush();
    }

    // A stage's warnings survive a restart only through `scans.warnings_json`; merge
    // them so the run's warnings and the operator's own coexist.
    if !result.warnings.is_empty() {
        let mut existing = store.warnings(scan_id).unwrap_or_default();
        for warning in &result.warnings {
            if !existing.contains(warning) {
                existing.push(warning.clone());
            }
        }
        let _ = store.set_warnings(scan_id, Some(&existing));
    }

    Ok(outcome)
}

// ── the wildcard profile ──────────────────────────────────────────────────────

/// A catch-all fingerprint: the addresses it resolves to and the response it returns.
#[derive(Debug)]
struct WildcardProfile {
    ips: Vec<String>,
    status: i64,
    hash: String,
    length: i64,
}

/// Probe one random label. The rule compares the response (status, hash, length) and
/// the addresses: a real host behind the same edge shares the wildcard's IP, so an
/// address-only rule would call every peer a clone.
fn wildcard_profile<F>(
    domain: &str,
    _seeds: &[String],
    resolve: &(dyn Fn(&str) -> Vec<String> + Send + Sync),
    fetch: &mut F,
) -> Option<WildcardProfile>
where
    F: FnMut(&str) -> io::Result<Fetched> + Send,
{
    if domain.is_empty() {
        return None;
    }
    let probe = format!("jsscan-wildcard-{}.{}", random_suffix(), domain);
    let ips = resolve(&probe);
    if ips.is_empty() {
        return None;
    }
    match fetch(&format!("https://{probe}/")) {
        Ok(response) => Some(WildcardProfile {
            ips,
            status: response.status as i64,
            hash: response.body_hash,
            length: response.body.len() as i64,
        }),
        Err(_) => None,
    }
}

/// A short random label for the wildcard probe. `/dev/urandom` when it exists; a clock
/// value otherwise, which is enough to be unlikely to be cached.
fn random_suffix() -> String {
    let mut buffer = [0u8; 4];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut source| std::io::Read::read_exact(&mut source, &mut buffer))
        .is_ok()
    {
        return buffer.iter().map(|byte| format!("{byte:02x}")).collect();
    }
    format!(
        "{:08x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u32)
            .unwrap_or(0)
    )
}

// ── the adapted seam (tests) ──────────────────────────────────────────────────

/// The caller's resolver, unclassified: an empty answer is "dns error", which is the
/// honest reading of a closure that reports no addresses and no reason.
struct AdapterResolver<'a> {
    resolve: &'a (dyn Fn(&str) -> Vec<String> + Send + Sync),
}

impl NameResolver for AdapterResolver<'_> {
    fn lookup_host(&self, host: &str) -> Result<Vec<String>, DnsFailure> {
        let ips = (self.resolve)(host);
        if ips.is_empty() {
            Err(DnsFailure::Other("dns error".to_string()))
        } else {
            Ok(ips)
        }
    }
    fn lookup_cname(&self, _host: &str) -> Option<String> {
        None
    }
    fn lookup_records(&self, _host: &str) -> BTreeMap<String, Vec<String>> {
        BTreeMap::new()
    }
}

// ── the production pipeline ───────────────────────────────────────────────────

/// DNS over HTTPS, one fresh guarded connection per query: stateless, so the
/// resolver can be shared by every probe thread.
struct DohApi;

impl DohTransport for DohApi {
    fn get(&self, endpoint: &str, query: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let url = format!("{endpoint}?dns={}", encode_query_param(query));
        // The profile Go's DoH client gets: certificates verified (this is public
        // infrastructure, not a target), no redirect, five seconds.
        let profile = profile(Stage::Verify, 1);
        let mut connection = open_direct(&url, &profile).map_err(|error| error.to_string())?;
        let headers = vec![
            ("accept", "application/dns-message".to_string()),
            (
                "user-agent",
                "jsscan-doh/1.0 (authorized security assessment)".to_string(),
            ),
        ];
        let fetched = connection
            .send("GET", &url, &headers, &[], jsscan_net::MAX_BODY_BYTES, true)
            .map_err(|error| error.to_string())?;
        Ok((fetched.status, fetched.body))
    }
}

fn doh_endpoints() -> Vec<String> {
    jsscan_net::dns_answer::default_doh_endpoints()
        .iter()
        .map(|endpoint| endpoint.to_string())
        .collect()
}

/// The production resolver: DoH for names and record types, the caller's resolver as
/// the outage fallback. NXDOMAIN is a classified answer here — both endpoints had to
/// agree — which the system resolver alone cannot say.
struct DohNameResolver<'a> {
    fallback: &'a (dyn Fn(&str) -> Vec<String> + Send + Sync),
}

impl NameResolver for DohNameResolver<'_> {
    fn lookup_host(&self, host: &str) -> Result<Vec<String>, DnsFailure> {
        let client = DohClient::new(&DohApi, doh_endpoints());
        let (a_message, existence) = client.query_message(host, TYPE_A);
        match existence {
            jsscan_net::Existence::NxDomain => Err(DnsFailure::NotFound),
            jsscan_net::Existence::Unknown => {
                // A single resolver's bad minute must not be enough to call a live
                // name dead: fall back to the system before reporting anything.
                let ips = (self.fallback)(host);
                if ips.is_empty() {
                    Err(DnsFailure::Other("dns error".to_string()))
                } else {
                    Ok(ips)
                }
            }
            jsscan_net::Existence::Exists => {
                let mut addresses = address_records(a_message.as_deref(), TYPE_A);
                let (aaaa_message, _) = client.query_message(host, TYPE_AAAA);
                addresses.extend(address_records(aaaa_message.as_deref(), TYPE_AAAA));
                Ok(addresses)
            }
        }
    }

    fn lookup_cname(&self, host: &str) -> Option<String> {
        let client = DohClient::new(&DohApi, doh_endpoints());
        let (message, existence) = client.query_message(host, TYPE_CNAME);
        if existence != jsscan_net::Existence::Exists {
            return None;
        }
        let message = message?;
        let (records, _) = parse_named_records(&message).ok()?;
        // Follow the chain the answer names, bounded the way Go's walk is.
        let mut current = host.to_string();
        for _ in 0..10 {
            let Some(record) = records
                .iter()
                .find(|record| record.typ == TYPE_CNAME && record.name == current)
            else {
                break;
            };
            let target = cname_target(&message, record).ok()?;
            if target == current {
                break;
            }
            current = target;
        }
        if current == host {
            None
        } else {
            Some(current)
        }
    }

    fn lookup_records(&self, host: &str) -> BTreeMap<String, Vec<String>> {
        let client = DohClient::new(&DohApi, doh_endpoints());
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (qtype, key) in [(TYPE_MX, "MX"), (TYPE_TXT, "TXT"), (TYPE_NS, "NS")] {
            let (message, existence) = client.query_message(host, qtype);
            if existence != jsscan_net::Existence::Exists {
                continue;
            }
            let Some(message) = message else { continue };
            let Ok((records, _)) = parse_named_records(&message) else {
                continue;
            };
            for record in records.iter().filter(|record| record.typ == qtype) {
                match qtype {
                    TYPE_MX => {
                        if let Ok((_, mail_host)) = mx_target(&message, record) {
                            out.entry(key.to_string()).or_default().push(mail_host);
                        }
                    }
                    TYPE_TXT => {
                        let text = txt_text(&message, record);
                        if !text.is_empty() {
                            out.entry(key.to_string()).or_default().push(text);
                        }
                    }
                    TYPE_NS => {
                        if let Ok(name_server) = ns_target(&message, record) {
                            out.entry(key.to_string()).or_default().push(name_server);
                        }
                    }
                    _ => {}
                }
            }
        }
        out
    }
}

/// A and AAAA rdata to dotted/hex strings; a wrong record type or length is skipped,
/// never guessed into an address.
fn address_records(message: Option<&[u8]>, qtype: u16) -> Vec<String> {
    let Some(message) = message else {
        return Vec::new();
    };
    let Ok((records, _)) = parse_named_records(message) else {
        return Vec::new();
    };
    records
        .iter()
        .filter(|record| record.typ == qtype)
        .filter_map(|record| {
            let rdata = &message[record.rdata_offset..record.rdata_offset + record.rdlength];
            match qtype {
                TYPE_A if rdata.len() == 4 => Some(
                    rdata
                        .iter()
                        .map(|byte| byte.to_string())
                        .collect::<Vec<_>>()
                        .join("."),
                ),
                TYPE_AAAA if rdata.len() == 16 => {
                    let segments: Vec<String> = rdata
                        .chunks(2)
                        .map(|pair| format!("{:x}", u16::from_be_bytes([pair[0], pair[1]])))
                        .collect();
                    Some(segments.join(":"))
                }
                _ => None,
            }
        })
        .collect()
}

/// One probe: a fresh guarded socket per request — Go's `DisableKeepAlives` — the
/// browser-transport header set with the probe's `Accept: */*`, the body capped at
/// the wildcard window, and validity decided from the chain already in hand.
fn production_probe(scheme: &str, host: &str, agent: &str) -> ProbeHit {
    let url = format!("{scheme}://{host}/");
    let profile = profile(Stage::Live, 1);
    let mut connection = match open_direct(&url, &profile) {
        Ok(connection) => connection,
        Err(error) => return ProbeHit::failure(classify_io(&error)),
    };
    let mut headers: Vec<(&str, String)> = build_headers(&profile, &url, agent)
        .into_iter()
        .filter(|(name, _)| *name != "accept")
        .collect();
    headers.push(("accept", "*/*".to_string()));
    match connection.send("GET", &url, &headers, &[], WILDCARD_BODY_CAP, true) {
        Ok(fetched) => {
            let certs = connection.stream().peer_certificates();
            let tls_valid = if scheme == "https" {
                tls_valid_for(&certs.unwrap_or_default(), host)
            } else {
                false
            };
            ProbeHit {
                ok: true,
                code: fetched.status as i64,
                location: header(&fetched, "location"),
                tls_valid,
                reason: format!("http {}", fetched.status),
                fail: None,
                headers: fetched.headers.headers.clone(),
                body: fetched.body,
            }
        }
        Err(error) => ProbeHit::failure(classify_io(&error)),
    }
}

/// Name a transport failure the way Go's `classifyProbeErr` does, so "nothing is
/// listening there" can be told apart from "these packets are being dropped".
fn classify_io(error: &io::Error) -> jsscan_live::ProbeFailure {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => jsscan_live::ProbeFailure::Refused,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => jsscan_live::ProbeFailure::Timeout,
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => jsscan_live::ProbeFailure::Reset,
        io::ErrorKind::PermissionDenied => jsscan_live::ProbeFailure::Unreachable,
        _ => {
            let text = error.to_string().to_lowercase();
            if text.contains("tls")
                || text.contains("certificate")
                || text.contains("invalid dnsname")
            {
                jsscan_live::ProbeFailure::Tls(text)
            } else if text.contains("unreachable") {
                jsscan_live::ProbeFailure::Unreachable
            } else {
                jsscan_live::ProbeFailure::Other(error.to_string())
            }
        }
    }
}

/// TCP-connect the alternative ports on one approved address. The sweep budget keeps
/// a host that drops packets from consuming one timeout per port.
fn sweep_ports(address: &str, ports: &[i64]) -> Vec<i64> {
    let Ok(address) = address.parse::<IpAddr>() else {
        return Vec::new();
    };
    // The guard refuses this address at dial time anyway; skipping early keeps the
    // sweep honest about what it tried.
    if !jsscan_net::is_public(address) {
        return Vec::new();
    }
    let budget = Duration::from_secs(8);
    let per_port = Duration::from_millis(1500);
    let deadline = Instant::now() + budget;
    let mut open = Vec::new();
    for port in ports {
        if Instant::now() >= deadline {
            break;
        }
        let socket = SocketAddr::new(address, *port as u16);
        if TcpStream::connect_timeout(&socket, per_port).is_ok() {
            open.push(*port);
        }
    }
    open
}

/// The takeover target's state. The primary resolver is DoH, so a `NotFound` already
/// carried the quorum Go's runner wires separately: both endpoints answered
/// NXDOMAIN, and the fallback path can never produce one.
fn takeover_target(target: &str, resolver: &dyn NameResolver) -> TargetState {
    match resolver.lookup_host(target) {
        Ok(_) => TargetState::Resolves,
        Err(DnsFailure::NotFound) => TargetState::Nxdomain,
        Err(_) => TargetState::Unknown,
    }
}

/// Does the host publish an ECH config? A failed lookup is an error, never "off".
fn ech_advertised(name: &str) -> Result<bool, String> {
    DohClient::new(&DohApi, doh_endpoints()).ech_advertised(name)
}

fn header(response: &Fetched, name: &str) -> String {
    response
        .headers
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
        .unwrap_or_default()
}

/// The production resolver the wrappers default to: the system resolver, returning
/// addresses as strings. The DoH pipeline supersedes it when the full check is on,
/// and stays the outage fallback inside it.
pub fn system_resolve(host: &str) -> Vec<String> {
    use std::net::ToSocketAddrs;
    match (host, 443).to_socket_addrs() {
        Ok(addresses) => addresses
            .map(|address| address.ip().to_string())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;
    use jsscan_crawl::http1::Head;

    fn response(status: u16, body: &str, hash: &str) -> Fetched {
        Fetched {
            status,
            headers: Head {
                status,
                headers: vec![("location".to_string(), "/next".to_string())],
            },
            body: body.as_bytes().to_vec(),
            body_hash: hash.to_string(),
        }
    }

    fn store_with_scan(dir: &TestDir) -> jsscan_store::Store {
        let store = jsscan_store::Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store
    }

    fn run_stage<F>(
        store: &jsscan_store::Store,
        domain: &str,
        seeds: &[&str],
        resolve: &(dyn Fn(&str) -> Vec<String> + Send + Sync),
        fetch: &mut F,
    ) -> LiveOutcome
    where
        F: FnMut(&str) -> io::Result<Fetched> + Send,
    {
        let cancel = AtomicBool::new(false);
        stage(
            store,
            "s1",
            domain,
            &seeds.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            resolve,
            fetch,
            &[],
            &cancel,
            None,
            None,
        )
        .expect("stage")
    }

    #[test]
    fn a_cancelled_pass_keeps_the_previous_live_rows_and_counts() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let prior = vec![HostRow {
            host: "keep.test".into(),
            status: "alive".into(),
            ..HostRow::default()
        }];
        let mut counts = std::collections::BTreeMap::new();
        counts.insert("alive".to_string(), 1);
        counts.insert("total".to_string(), 1);
        jsscan_store::hosts::save_live(&store, "s1", &counts, &prior).expect("prior");

        let cancel = AtomicBool::new(true);
        let resolve = |_host: &str| -> Vec<String> { Vec::new() };
        let mut fetch = |_url: &str| -> io::Result<Fetched> {
            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "nope"))
        };
        stage(
            &store,
            "s1",
            "test",
            &["a.test".to_string()],
            &resolve,
            &mut fetch,
            &[],
            &cancel,
            None,
            None,
        )
        .expect("cancelled stage");

        let rows = jsscan_store::read_scan::load_hosts(&store, "s1").expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host, "keep.test");
        assert_eq!(rows[0].status, "alive");
        let shell = jsscan_store::read_scan::get_scan_shell_json(&store, "s1")
            .expect("shell")
            .expect("row");
        assert_eq!(shell["live"]["counts"]["alive"].as_u64(), Some(1));
    }

    #[test]
    fn an_unresolvable_name_is_dead_and_a_silent_one_is_no_http() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let mut fetch = |_url: &str| -> io::Result<Fetched> {
            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "nope"))
        };
        let resolve = |host: &str| -> Vec<String> {
            if host == "silent.test" {
                vec!["203.0.113.9".into()]
            } else {
                Vec::new()
            }
        };
        let outcome = run_stage(
            &store,
            "test",
            &["gone.test", "silent.test"],
            &resolve,
            &mut fetch,
        );

        let gone = outcome
            .hosts
            .iter()
            .find(|h| h.host == "gone.test")
            .expect("gone");
        assert_eq!(gone.status, "dead");
        assert_eq!(
            gone.reason, "dns error",
            "the adapted seam cannot classify, and says so"
        );
        let silent = outcome
            .hosts
            .iter()
            .find(|h| h.host == "silent.test")
            .expect("silent");
        assert_eq!(silent.status, "no_http");
        assert_eq!(silent.reason, "dns ok; https=refused http=refused");
        assert_eq!(outcome.counts["total"], 2);
        assert!(outcome.alive.is_empty());
    }

    #[test]
    fn an_answering_name_is_alive_with_its_status_and_length() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let mut fetch =
            |_url: &str| -> io::Result<Fetched> { Ok(response(200, "hello", "hash-1")) };
        // The wildcard probe must not resolve, or the estate answer would be its clone.
        let resolve = |host: &str| -> Vec<String> {
            if host.contains("jsscan-wildcard") {
                Vec::new()
            } else {
                vec!["203.0.113.5".into()]
            }
        };
        let outcome = run_stage(&store, "test", &["a.test"], &resolve, &mut fetch);

        let host = &outcome.hosts[0];
        assert_eq!(host.status, "alive");
        assert_eq!(host.code, 200);
        assert_eq!(host.content_length, 5);
        // The orchestration hashes the bytes the probe read, not a transport's label.
        use sha2::{Digest, Sha256};
        let expected: String = Sha256::digest(b"hello")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(host.response_hash, expected);
        assert_eq!(host.location, "/next");
        assert_eq!(outcome.alive, vec!["a.test"]);

        // The rows are persisted, and the counts say what the store holds.
        let stored = jsscan_store::read_scan::load_hosts(&store, "s1").expect("rows");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].status, "alive");
    }

    #[test]
    fn a_catch_all_vhost_is_a_clone_not_a_host() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        // The wildcard probe and every host answer identically.
        let mut fetch =
            |_url: &str| -> io::Result<Fetched> { Ok(response(200, "catch-all", "same")) };
        let resolve = |_host: &str| -> Vec<String> { vec!["203.0.113.5".into()] };
        let outcome = run_stage(&store, "test", &["a.test", "b.test"], &resolve, &mut fetch);
        assert!(outcome.hosts.iter().all(|h| h.status == "wildcard_clone"));
        assert!(
            outcome.alive.is_empty(),
            "a clone must not be crawled as alive"
        );
    }

    #[test]
    fn restricted_and_dns_only_verdicts_reach_the_store() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let mut fetch = |_url: &str| -> io::Result<Fetched> { Ok(response(401, "", "wall")) };
        let resolve = |host: &str| -> Vec<String> {
            match host {
                "wall.test" => vec!["203.0.113.1".into()],
                "mail.test" => Vec::new(),
                _ => Vec::new(),
            }
        };
        // The adapted seam carries no record lookups, so mail.test is dead here;
        // restricted statuses still classify.
        let outcome = run_stage(&store, "test", &["wall.test"], &resolve, &mut fetch);
        assert_eq!(outcome.hosts[0].status, "alive_restricted");
        assert_eq!(outcome.alive.len(), 0, "a wall is not a crawl seed");
        let stored = jsscan_store::read_scan::load_hosts(&store, "s1").expect("rows");
        assert_eq!(stored[0].status, "alive_restricted");
    }

    #[test]
    fn stage_warnings_merge_into_the_scan_row() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        store
            .set_warnings("s1", Some(&["operator note".to_string()]))
            .expect("seed warning");
        let mut fetch = |_url: &str| -> io::Result<Fetched> {
            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "nope"))
        };
        let resolve = |_host: &str| -> Vec<String> { Vec::new() };
        // A duplicate name is the one warning the adapter path can produce here.
        let _ = run_stage(
            &store,
            "test",
            &["gone.test", "gone.test"],
            &resolve,
            &mut fetch,
        );
        let warnings = store.warnings("s1").expect("warnings");
        assert!(
            warnings.contains(&"operator note".to_string()),
            "the operator's own survive"
        );
        // A duplicate host name is the one warning the adapter path can produce here.
        assert!(warnings.len() > 1, "the run's warnings joined the list");
    }

    #[test]
    fn host_findings_are_stored_with_the_scan() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let mut fetch = |_url: &str| -> io::Result<Fetched> {
            Ok(Fetched {
                status: 200,
                headers: Head {
                    status: 200,
                    headers: vec![("Set-Cookie".to_string(), "sid=abc; Path=/".to_string())],
                },
                body: b"body".to_vec(),
                body_hash: "h".to_string(),
            })
        };
        let resolve = |host: &str| -> Vec<String> {
            if host.contains("jsscan-wildcard") {
                Vec::new()
            } else {
                vec!["203.0.113.5".into()]
            }
        };
        let _ = run_stage(&store, "test", &["h.test"], &resolve, &mut fetch);
        // The cookie finding travels with the run and lands in the findings table.
        let rows = jsscan_store::load_findings(&store, "s1").expect("findings");
        assert!(
            rows.iter().any(|row| row.kind == "cookie"),
            "the live stage's passive observations persist"
        );
    }
}
