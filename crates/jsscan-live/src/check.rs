//! The probe pipeline: which of the enumerated names are real hosts.
//!
//! Ported from `Check`, `probeOne`, `resolveHost`, `sweepPorts` and `finalise` in
//! `internal/live/live.go`. The orchestration is transport-free: every capability the
//! Go code reaches through an injected resolver, HTTP client, TLS analyzer, port
//! sweeper and DoH lookup arrives here as a trait object or closure, so the whole
//! decision tree is testable without a network and the runner supplies the production
//! implementations.
//!
//! The paths, in the order a host walks them:
//!
//! - CNAME chain, then addresses. No address: extra records make the name `dns_only`,
//!   a dangling CNAME makes it `dangling` (with a takeover opinion on the target),
//!   nothing at all is `dead`.
//! - HTTPS first, then HTTP, each retried once with the browser agent when the first
//!   probe was dropped. An answer is `alive`, or `alive_restricted` for 401/403, or a
//!   `wildcard_clone` when it matches the catch-all profile.
//! - Nothing answered: the alternative-port sweep, then `no_http` with the per-scheme
//!   failure classes and any open ports.
//!
//! The response hash is taken over the bytes the probe read — the same byte window
//! the wildcard profile hashed, or the clone filter can never match.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jsscan_signals::{user_agent_for_host, Headers};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    check_takeover, dns_reason, is_retryable_probe, is_wildcard_dns_match, is_wildcard_http_match,
    normalize_host, scheme_fail, Counts, DnsFailure, Host, ProbeFailure, ScanResult, TargetState,
    WildcardMatcher,
};

/// The agent the retry sends when the plain probe was dropped: WAFs routinely drop
/// unknown agents, and a blocked probe looks identical to a dead host.
pub const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

/// The alternative ports a host that answered on neither 80 nor 443 gets swept.
pub const DEFAULT_PROBE_PORTS: &[i64] = &[8080, 8443, 8000, 3000, 9090, 4443];

/// The wide sweep, only with `Options::deep`. Database ports are deliberately absent.
pub const DEEP_PROBE_PORTS: &[i64] = &[
    80, 443, 3000, 3001, 4443, 5000, 5601, 6443, 7001, 7002, 8000, 8001, 8080, 8081, 8088, 8443,
    8444, 8888, 9000, 9090, 9091, 9200, 9300, 9443, 10443,
];

/// How one host's DNS is answered.
pub trait NameResolver: Send + Sync {
    /// The addresses, or the failure the reason string records.
    fn lookup_host(&self, host: &str) -> Result<Vec<String>, DnsFailure>;
    /// The canonical name after zero or more CNAME hops. `None` is "no CNAME" — a
    /// resolver error means the same thing here, as Go's chain walk breaks on error.
    fn lookup_cname(&self, host: &str) -> Option<String>;
    /// The non-address records a name carries. Per-type errors are absence: Go
    /// ignores each lookup's error and keeps what answered.
    fn lookup_records(&self, host: &str) -> BTreeMap<String, Vec<String>>;
}

/// The TLS analyzer signature: the info JSON the live stage stores.
pub type TlsAnalyze<'a> = dyn Fn(&str, u16) -> Option<Value> + Send + Sync + 'a;
/// The port sweeper signature: the open ports on one address.
pub type PortSweep<'a> = dyn Fn(&str, &[i64]) -> Vec<i64> + Send + Sync + 'a;
/// The takeover target's state, after whatever confirmation the caller trusts.
pub type TakeoverTarget<'a> = dyn Fn(&str) -> TargetState + Send + Sync + 'a;
/// The ECH lookup: a failed answer is an error, never "not advertised".
pub type EchLookup<'a> = dyn Fn(&str) -> Result<bool, String> + Send + Sync + 'a;

/// One probe result, as the injected transport reports it.
#[derive(Debug, Clone)]
pub struct ProbeHit {
    pub ok: bool,
    pub code: i64,
    pub location: String,
    /// Whether the HTTPS certificate is one a browser would accept. Meaningless for
    /// plain HTTP.
    pub tls_valid: bool,
    /// The operator-facing reason, `http {status}` on success.
    pub reason: String,
    /// The transport failure class, empty on success.
    pub fail: Option<ProbeFailure>,
    pub headers: Vec<(String, String)>,
    /// The body bytes read — capped by the transport at the wildcard profile's
    /// window, so both sides of the clone comparison hash the same amount.
    pub body: Vec<u8>,
}

impl ProbeHit {
    /// A transport failure, the shape every error path builds.
    pub fn failure(fail: ProbeFailure) -> Self {
        Self {
            ok: false,
            code: 0,
            location: String::new(),
            tls_valid: false,
            reason: String::new(),
            fail: Some(fail),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

/// The injected capabilities `check` needs. Every closure is `Send + Sync` because
/// hosts are probed concurrently; the prober is shared through one and the production
/// implementation opens a fresh socket per probe, exactly Go's `DisableKeepAlives`.
pub struct Probes<'a> {
    pub resolver: &'a dyn NameResolver,
    pub probe: &'a (dyn Fn(&str, &str, &str) -> ProbeHit + Send + Sync),
    /// The TLS analyzer, `(host, port) -> info`. Absent means the row carries no
    /// `tls_info` — the test harness's honest omission.
    pub tls_analyze: Option<&'a TlsAnalyze<'a>>,
    /// The alternative-port sweeper, `(address, ports) -> open`. The timeout and the
    /// sweep budget are the implementation's business.
    pub port_sweep: Option<&'a PortSweep<'a>>,
    /// The takeover target's state, confirming an NXDOMAIN the primary resolver
    /// reported. Absent disables takeover decisions.
    pub takeover_target: Option<&'a TakeoverTarget<'a>>,
    /// The ECH lookup (HTTPS RR). Only alive hosts are asked, capped.
    pub ech_lookup: Option<&'a EchLookup<'a>>,
    /// Progress after each host finishes, `(done, total)`.
    pub progress: Option<&'a (dyn Fn(usize, usize) + Send + Sync)>,
    /// The run's cancellation, checked between hosts — never inside one, so a
    /// half-probed host is never stored as a result.
    pub cancelled: &'a (dyn Fn() -> bool + Send + Sync),
}

/// What a `check` run tunes.
#[derive(Debug, Clone)]
pub struct Options {
    /// Hosts probed at once. Go's default is 64.
    pub concurrency: usize,
    /// Retries for a transient DNS failure. Go's default is 2.
    pub resolve_attempts: usize,
    /// The ports swept when neither scheme answered; empty selects the default set,
    /// or the deep set when `deep` is on.
    pub probe_ports: Vec<i64>,
    pub deep: bool,
    pub wildcard: Option<WildcardMatcher>,
    /// The HTTPS-RR lookups one run may make. Go's default is 100.
    pub max_ech_lookups: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            concurrency: 64,
            resolve_attempts: 2,
            probe_ports: Vec::new(),
            deep: false,
            wildcard: None,
            max_ech_lookups: 100,
        }
    }
}

const RESOLVE_RETRY_BACKOFF: Duration = Duration::from_millis(400);

/// Probe hosts for DNS and HTTP(S) liveness.
///
/// `domain` is recorded for provenance and filters nothing — that belongs to
/// enumeration. Duplicates and junk names are counted in warnings, not probed.
pub fn check(domain: &str, hosts: &[String], options: &Options, probes: &Probes<'_>) -> ScanResult {
    let mut warnings: Vec<String> = Vec::new();

    // Deduplicate in first-seen order, then sort so the result is already ordered.
    let mut seen: HashSet<String> = HashSet::new();
    let mut ordered: Vec<String> = Vec::with_capacity(hosts.len());
    let mut dupes = 0usize;
    let mut invalid = 0usize;
    for raw in hosts {
        let host = normalize_host(raw);
        if host.is_empty() {
            invalid += 1;
            continue;
        }
        if !seen.insert(host.clone()) {
            dupes += 1;
            continue;
        }
        ordered.push(host);
    }
    ordered.sort();
    if dupes > 0 {
        warnings.push(format!("skipped {dupes} duplicate host name(s)"));
    }
    if invalid > 0 {
        warnings.push(format!("skipped {invalid} invalid host name(s)"));
    }

    let mut result = ScanResult {
        domain: domain.trim().to_lowercase(),
        hosts: Vec::new(),
        counts: Counts::default(),
        warnings,
        findings: Vec::new(),
    };
    if ordered.is_empty() {
        result.counts.total = 0;
        return result;
    }

    let workers = options.concurrency.min(ordered.len());
    let cursor = AtomicUsize::new(0);
    let rows: Mutex<Vec<Option<Host>>> = Mutex::new(vec![None; ordered.len()]);
    let findings: Mutex<Vec<jsscan_signals::Finding>> = Mutex::new(Vec::new());
    let completed = AtomicUsize::new(0);

    // One worker runs inline, on the calling thread: a caller whose transport is not
    // Send (the runner's test seam shares one fetch closure) probes sequentially, and
    // a one-host run pays no spawn at all.
    let run_one = |index: usize| {
        let host = &ordered[index];
        if (probes.cancelled)() {
            rows.lock().unwrap_or_else(|poisoned| poisoned.into_inner())[index] = Some(Host {
                host: host.clone(),
                status: crate::STATUS_NOT_CHECKED.into(),
                reason: "cancelled".into(),
                ..Host::default()
            });
            return;
        }
        let (row, found) = probe_one(host, options, probes);
        if !found.is_empty() {
            findings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend(found);
        }
        rows.lock().unwrap_or_else(|poisoned| poisoned.into_inner())[index] = Some(row);
        let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(progress) = probes.progress {
            progress(done, ordered.len());
        }
    };

    if workers <= 1 {
        for index in 0..ordered.len() {
            run_one(index);
        }
    } else {
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let index = cursor.fetch_add(1, Ordering::Relaxed);
                    if index >= ordered.len() {
                        break;
                    }
                    run_one(index);
                });
            }
        });
    }

    let rows = rows
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    result.hosts = rows
        .into_iter()
        .map(|row| row.unwrap_or_default())
        .collect();
    result.findings = findings
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let cancelled = (probes.cancelled)();
    finalise(&mut result, cancelled);
    if probes.ech_lookup.is_some() {
        apply_ech(&mut result, probes, options.max_ech_lookups);
    }
    result
}

/// Resolve one name with retries. A transient failure is worth another attempt;
/// NXDOMAIN is a real answer and is not retried.
fn resolve_host(host: &str, options: &Options, probes: &Probes<'_>) -> (Vec<String>, String) {
    let attempts = options.resolve_attempts.max(1);
    let mut reason = String::from("no addresses");
    for attempt in 0..attempts {
        if attempt > 0 {
            if (probes.cancelled)() {
                return (Vec::new(), reason);
            }
            std::thread::sleep(RESOLVE_RETRY_BACKOFF);
        }
        match probes.resolver.lookup_host(host) {
            Ok(ips) if !ips.is_empty() => return (ips, String::new()),
            Ok(_) => reason = String::from("no addresses"),
            Err(failure) => {
                reason = dns_reason(&failure).to_string();
                // NXDOMAIN: no point retrying.
                if matches!(failure, DnsFailure::NotFound) {
                    break;
                }
                // A cancelled run does not spend its backoff sleeping.
                if (probes.cancelled)() {
                    return (Vec::new(), reason);
                }
            }
        }
    }
    (Vec::new(), reason)
}

/// Probe one host through every path it can take.
fn probe_one(
    host: &str,
    options: &Options,
    probes: &Probes<'_>,
) -> (Host, Vec<jsscan_signals::Finding>) {
    let started = Instant::now();
    let mut out = Host {
        host: host.to_string(),
        ..Host::default()
    };

    if let Some(cname) = probes.resolver.lookup_cname(host) {
        out.cname = cname;
    }

    let (ips, dns_fail) = resolve_host(host, options, probes);
    if ips.is_empty() {
        // No address. The name can still be a live DNS entity, or a CNAME whose
        // target outlived the resource it pointed at.
        let mut records = probes.resolver.lookup_records(host);
        if !out.cname.is_empty() {
            records
                .entry("CNAME".to_string())
                .or_default()
                .push(out.cname.clone());
        }
        out.dns_records = records;

        if !out.cname.is_empty() {
            out.status = crate::STATUS_DANGLING.into();
            out.reason = "cname target does not resolve".into();
            // The provider is worth recording even when the hostname cannot be
            // claimed, so the row says where the record points without claiming a
            // takeover that is impossible.
            if let Some(target) = probes.takeover_target {
                let (provider, claimable, vulnerable) = check_takeover(&out.cname, "", 0, target);
                if !provider.is_empty() {
                    out.takeover_provider = provider;
                    out.takeover_claimable = claimable;
                    out.takeover_vulnerable = vulnerable;
                    out.reason = format!("dangling cname -> {}", out.takeover_provider);
                    if !claimable {
                        out.reason += " (provider hostname not claimable)";
                    }
                    if vulnerable {
                        out.warning = format!(
                            "subdomain takeover candidate: {host} -> {}",
                            out.takeover_provider
                        );
                    }
                }
            }
            out.elapsed_ms = started.elapsed().as_millis() as i64;
            return (out, Vec::new());
        }

        if !out.dns_records.is_empty() {
            out.status = crate::STATUS_DNS_ONLY.into();
            out.reason = format!(
                "no address; records present: {}",
                out.dns_records
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(",")
            );
            out.elapsed_ms = started.elapsed().as_millis() as i64;
            return (out, Vec::new());
        }

        out.status = crate::STATUS_DEAD.into();
        out.reason = dns_fail;
        out.elapsed_ms = started.elapsed().as_millis() as i64;
        return (out, Vec::new());
    }
    let mut ips = ips;
    if ips.len() > 1 {
        ips.sort();
    }
    out.ips = ips.clone();

    // HTTPS first: most live hosts terminate TLS, and many plain-HTTP listeners only
    // redirect. Trying HTTPS once avoids a wasted HTTP round-trip on the common path.
    let mut https = probe_once(probes, "https", host);
    if !https.ok && is_retryable_probe(fail_class(&https)) {
        https = (probes.probe)("https", host, BROWSER_USER_AGENT);
    }
    if https.ok {
        let hash = hex_digest(&https.body);
        out.response_hash = hash.clone();
        out.content_length = https.body.len() as i64;

        if is_wildcard_http_match(
            https.code,
            &hash,
            out.content_length,
            options.wildcard.as_ref(),
        ) {
            out.status = crate::STATUS_WILDCARD_CLONE.into();
            out.code = https.code;
            out.location = https.location;
            out.tls_valid = Some(https.tls_valid);
            out.reason = "matched wildcard profile".into();
            out.elapsed_ms = started.elapsed().as_millis() as i64;
            return (out, Vec::new());
        }

        // 401/403 stay in the estate: a wall is an answer, and the crawler and the
        // nuclei pass both use these hosts.
        out.status = if https.code == 401 || https.code == 403 {
            crate::STATUS_ALIVE_RESTRICTED.into()
        } else {
            crate::STATUS_ALIVE.into()
        };
        out.code = https.code;
        out.location = https.location;
        out.tls_valid = Some(https.tls_valid);
        out.reason = https.reason.clone();

        if let Some(analyze) = probes.tls_analyze {
            out.tls_info = analyze(host, 443);
        }
        out.tech_hints = extract_hints(&https.headers, &https.body, out.tls_info.as_ref());
        let page_url = format!("https://{host}/");
        let found = response_findings(&https.headers, host, &page_url);

        // A takeover opinion needs a body, a status and the target's state.
        if let Some(target) = probes.takeover_target {
            let body = String::from_utf8_lossy(&https.body).into_owned();
            let (provider, claimable, vulnerable) =
                check_takeover(&out.cname, &body, https.code, target);
            if vulnerable {
                out.takeover_provider = provider;
                out.takeover_claimable = claimable;
                out.takeover_vulnerable = true;
                out.reason = format!("potential subdomain takeover: {}", out.takeover_provider);
                if claimable {
                    out.warning = format!(
                        "subdomain takeover detected: {host} -> {}",
                        out.takeover_provider
                    );
                }
            }
        }

        out.elapsed_ms = started.elapsed().as_millis() as i64;
        return (out, found);
    }

    let mut http = probe_once(probes, "http", host);
    if !http.ok && is_retryable_probe(fail_class(&http)) {
        http = (probes.probe)("http", host, BROWSER_USER_AGENT);
    }
    if http.ok {
        let hash = hex_digest(&http.body);
        out.response_hash = hash.clone();
        out.content_length = http.body.len() as i64;

        if is_wildcard_http_match(
            http.code,
            &hash,
            out.content_length,
            options.wildcard.as_ref(),
        ) {
            out.status = crate::STATUS_WILDCARD_CLONE.into();
            out.code = http.code;
            out.location = http.location;
            out.reason = "matched wildcard profile".into();
            out.elapsed_ms = started.elapsed().as_millis() as i64;
            return (out, Vec::new());
        }

        out.status = if http.code == 401 || http.code == 403 {
            crate::STATUS_ALIVE_RESTRICTED.into()
        } else {
            crate::STATUS_ALIVE.into()
        };
        out.code = http.code;
        out.location = http.location;
        out.reason = http.reason.clone();
        out.tech_hints = extract_hints(&http.headers, &http.body, None);
        let page_url = format!("http://{host}/");
        let found = response_findings(&http.headers, host, &page_url);

        if let Some(target) = probes.takeover_target {
            let body = String::from_utf8_lossy(&http.body).into_owned();
            let (provider, claimable, vulnerable) =
                check_takeover(&out.cname, &body, http.code, target);
            if vulnerable {
                out.takeover_provider = provider;
                out.takeover_claimable = claimable;
                out.takeover_vulnerable = true;
                out.reason = format!("potential subdomain takeover: {}", out.takeover_provider);
                if claimable {
                    out.warning = format!(
                        "subdomain takeover detected: {host} -> {}",
                        out.takeover_provider
                    );
                }
            }
        }

        out.elapsed_ms = started.elapsed().as_millis() as i64;
        return (out, found);
    }

    // DNS resolved but nothing answered: a catch-all still owns the name.
    if is_wildcard_dns_match(&ips, options.wildcard.as_ref()) {
        out.status = crate::STATUS_WILDCARD_CLONE.into();
        out.reason = "matched wildcard profile (dns-only)".into();
        out.elapsed_ms = started.elapsed().as_millis() as i64;
        return (out, Vec::new());
    }

    // Nothing answered on 80/443. Plenty of services never listen there, so try the
    // common alternatives before writing the host off as unreachable.
    let ports = if options.probe_ports.is_empty() {
        if options.deep {
            DEEP_PROBE_PORTS.to_vec()
        } else {
            DEFAULT_PROBE_PORTS.to_vec()
        }
    } else {
        options.probe_ports.clone()
    };
    if let Some(sweep) = probes.port_sweep {
        let open = sweep(&ips[0], &ports);
        if !open.is_empty() {
            out.open_ports = open.clone();
            if let Some(analyze) = probes.tls_analyze {
                for port in &open {
                    if matches!(port, 443 | 8443 | 4443 | 9443) && out.tls_info.is_none() {
                        out.tls_info = analyze(host, *port as u16);
                    }
                }
            }
        }
    }

    if let Some(target) = probes.takeover_target {
        let (provider, claimable, vulnerable) = check_takeover(&out.cname, "", 0, target);
        if vulnerable {
            out.takeover_provider = provider;
            out.takeover_claimable = claimable;
            out.takeover_vulnerable = true;
            out.reason = format!("potential subdomain takeover: {}", out.takeover_provider);
            if claimable {
                out.warning = format!(
                    "subdomain takeover detected: {host} -> {}",
                    out.takeover_provider
                );
            }
        }
    }

    out.status = crate::STATUS_NO_HTTP.into();
    let mut reason = format!(
        "dns ok; https={} http={}",
        scheme_fail(https.ok, https.fail.as_ref()),
        scheme_fail(http.ok, http.fail.as_ref())
    );
    if !out.open_ports.is_empty() {
        // Go's %v renders a slice space-separated inside brackets.
        reason = format!(
            "{reason}; open ports [{}]",
            out.open_ports
                .iter()
                .map(|port| port.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    out.reason = reason;
    out.elapsed_ms = started.elapsed().as_millis() as i64;
    (out, Vec::new())
}

/// One scheme probe with the host's own agent: the per-host browser profile first,
/// the caller's retry free to send the browser agent instead.
fn probe_once(probes: &Probes<'_>, scheme: &str, host: &str) -> ProbeHit {
    (probes.probe)(scheme, host, user_agent_for_host(host))
}

fn fail_class(hit: &ProbeHit) -> &'static str {
    hit.fail
        .as_ref()
        .map(|failure| failure.class())
        .unwrap_or("error")
}

fn extract_hints(
    headers: &[(String, String)],
    body: &[u8],
    tls_info: Option<&Value>,
) -> Vec<String> {
    let block = Headers::from_pairs(headers.to_vec());
    let body = String::from_utf8_lossy(body);
    crate::tech_hints::extract_tech_hints(&block, &body, tls_info)
}

/// The passive observations made from a response already in hand: headers, cookies
/// and the edge vendor. No extra request is made to obtain them.
fn response_findings(
    headers: &[(String, String)],
    host: &str,
    page_url: &str,
) -> Vec<jsscan_signals::Finding> {
    let block = Headers::from_pairs(headers.to_vec());
    let mut found = jsscan_signals::analyze_headers(&block, page_url);
    found.extend(jsscan_signals::analyze_cookies(&block, page_url));
    found.extend(jsscan_signals::fingerprint_waf(&block, host));
    found
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The status histogram, the warnings, and the findings lifted off the host rows.
fn finalise(result: &mut ScanResult, cancelled: bool) {
    let mut counts = Counts {
        total: result.hosts.len() as i64,
        ..Counts::default()
    };
    let mut warnings = std::mem::take(&mut result.warnings);
    let findings = std::mem::take(&mut result.findings);
    for host in &result.hosts {
        match host.status.as_str() {
            crate::STATUS_ALIVE => counts.alive += 1,
            crate::STATUS_ALIVE_RESTRICTED => counts.alive_restricted += 1,
            crate::STATUS_WILDCARD_CLONE => counts.wildcard_clone += 1,
            crate::STATUS_DANGLING => counts.dangling += 1,
            crate::STATUS_DNS_ONLY => counts.dns_only += 1,
            crate::STATUS_DEAD => counts.dead += 1,
            crate::STATUS_NO_HTTP => counts.no_http += 1,
            crate::STATUS_NOT_CHECKED => counts.not_checked += 1,
            _ => {}
        }
        if !host.warning.is_empty() {
            warnings.push(host.warning.clone());
        }
    }
    if cancelled {
        warnings.push("run cancelled before all hosts were checked".to_string());
    }
    warnings.sort();
    result.warnings = warnings;
    result.findings = findings;
    result.counts = counts;
}

/// Ask the HTTPS RR of alive hosts for an ECH config, at most `cap` hosts, eight at
/// a time. A failed lookup leaves the field false: "not advertised" is only claimed
/// when the answer was read.
fn apply_ech(result: &mut ScanResult, probes: &Probes<'_>, cap: usize) {
    let Some(lookup) = probes.ech_lookup else {
        return;
    };
    let cap = if cap == 0 { 100 } else { cap };
    let eligible: Vec<usize> = result
        .hosts
        .iter()
        .enumerate()
        .filter(|(_, host)| {
            host.status == crate::STATUS_ALIVE || host.status == crate::STATUS_ALIVE_RESTRICTED
        })
        .map(|(index, _)| index)
        .take(cap)
        .collect();

    for group in eligible.chunks(8) {
        let outcomes: Vec<(usize, Result<bool, String>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = group
                .iter()
                .map(|index| {
                    let host = &result.hosts[*index].host;
                    scope.spawn(move || (*index, lookup(host)))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap_or((0, Err(String::from("join")))))
                .collect()
        });
        for (index, answer) in outcomes {
            if index < result.hosts.len() {
                if let Ok(advertised) = answer {
                    result.hosts[index].ech_adserved = advertised;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeResolver {
        answers: BTreeMap<String, Vec<String>>,
        cnames: BTreeMap<String, String>,
        records: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    }

    impl FakeResolver {
        fn new() -> Self {
            Self {
                answers: BTreeMap::new(),
                cnames: BTreeMap::new(),
                records: BTreeMap::new(),
            }
        }
        fn with(mut self, host: &str, ips: &[&str]) -> Self {
            self.answers.insert(
                host.to_string(),
                ips.iter().map(|ip| ip.to_string()).collect(),
            );
            self
        }
        fn with_cname(mut self, host: &str, target: &str) -> Self {
            self.cnames.insert(host.to_string(), target.to_string());
            self
        }
        fn with_records(mut self, host: &str, kind: &str, values: &[&str]) -> Self {
            self.records.entry(host.to_string()).or_default().insert(
                kind.to_string(),
                values.iter().map(|value| value.to_string()).collect(),
            );
            self
        }
    }

    impl NameResolver for FakeResolver {
        fn lookup_host(&self, host: &str) -> Result<Vec<String>, DnsFailure> {
            match self.answers.get(host) {
                Some(ips) => Ok(ips.clone()),
                None => Err(DnsFailure::NotFound),
            }
        }
        fn lookup_cname(&self, host: &str) -> Option<String> {
            self.cnames.get(host).cloned()
        }
        fn lookup_records(&self, host: &str) -> BTreeMap<String, Vec<String>> {
            self.records.get(host).cloned().unwrap_or_default()
        }
    }

    fn hit(code: i64, body: &str) -> ProbeHit {
        ProbeHit {
            ok: true,
            code,
            location: String::new(),
            tls_valid: true,
            reason: format!("http {code}"),
            fail: None,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn refused() -> ProbeHit {
        ProbeHit::failure(ProbeFailure::Refused)
    }

    /// A prober scripted per (scheme, host); an error string simulates a transport
    /// failure, an unlisted pair is refused.
    fn scripted_prober(
        script: BTreeMap<(String, String), Result<ProbeHit, String>>,
    ) -> impl Fn(&str, &str, &str) -> ProbeHit + Send + Sync {
        let script = Mutex::new(script);
        move |scheme: &str, host: &str, _agent: &str| {
            let script = script
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match script.get(&(scheme.to_string(), host.to_string())) {
                Some(Ok(found)) => found.clone(),
                Some(Err(class)) => {
                    let failure = match class.as_str() {
                        "refused" => ProbeFailure::Refused,
                        "timeout" => ProbeFailure::Timeout,
                        "reset" => ProbeFailure::Reset,
                        other => ProbeFailure::Other(other.to_string()),
                    };
                    ProbeHit::failure(failure)
                }
                None => refused(),
            }
        }
    }

    fn never_cancelled() -> bool {
        false
    }

    fn probes<'a>(
        resolver: &'a FakeResolver,
        prober: &'a (dyn Fn(&str, &str, &str) -> ProbeHit + Send + Sync),
    ) -> Probes<'a> {
        static NEVER_CANCELLED: fn() -> bool = never_cancelled;
        Probes {
            resolver,
            probe: prober,
            tls_analyze: None,
            port_sweep: None,
            takeover_target: None,
            ech_lookup: None,
            progress: None,
            cancelled: &NEVER_CANCELLED,
        }
    }

    fn run<'a>(
        hosts: &[&str],
        options: &Options,
        resolver: &'a FakeResolver,
        prober: &'a (dyn Fn(&str, &str, &str) -> ProbeHit + Send + Sync),
    ) -> ScanResult {
        check(
            "test",
            &hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
            options,
            &probes(resolver, prober),
        )
    }

    /// The names a crawl should visit: the alive hosts.
    fn alive_seeds(result: &ScanResult) -> Vec<String> {
        result
            .hosts
            .iter()
            .filter(|host| host.status == "alive")
            .map(|host| host.host.clone())
            .collect()
    }

    #[test]
    fn an_answering_host_is_alive_and_a_restricted_one_stays_in_the_estate() {
        let resolver = FakeResolver::new()
            .with("a.test", &["203.0.113.1"])
            .with("b.test", &["203.0.113.2"]);
        let prober = scripted_prober(BTreeMap::from([
            (
                ("https".into(), "a.test".into()),
                Ok(hit(200, "<html>hello</html>")),
            ),
            (("https".into(), "b.test".into()), Ok(hit(403, "forbidden"))),
        ]));
        let result = run(
            &["a.test", "b.test"],
            &Options::default(),
            &resolver,
            &prober,
        );

        let alive = &result.hosts[0];
        assert_eq!(alive.status, "alive");
        assert_eq!(alive.code, 200);
        assert_eq!(alive.content_length, 18);
        assert_eq!(alive.reason, "http 200");
        assert_eq!(alive.tls_valid, Some(true));
        assert_eq!(
            alive.response_hash,
            hex_digest(b"<html>hello</html>"),
            "the hash covers the bytes the probe read"
        );

        let restricted = &result.hosts[1];
        assert_eq!(restricted.status, "alive_restricted");
        assert_eq!(result.counts.alive, 1, "the histogram counts alive only");
        assert_eq!(alive_seeds(&result), vec!["a.test"]);
    }

    #[test]
    fn a_host_that_resolves_but_never_answers_is_no_http_with_both_schemes_named() {
        let resolver = FakeResolver::new().with("silent.test", &["203.0.113.9"]);
        let prober = scripted_prober(BTreeMap::from([
            (
                ("https".into(), "silent.test".into()),
                Err("refused".to_string()),
            ),
            (
                ("http".into(), "silent.test".into()),
                Err("refused".to_string()),
            ),
        ]));
        let result = run(&["silent.test"], &Options::default(), &resolver, &prober);

        let host = &result.hosts[0];
        assert_eq!(host.status, "no_http");
        assert_eq!(host.reason, "dns ok; https=refused http=refused");
        assert_eq!(result.counts.no_http, 1);
    }

    #[test]
    fn a_waf_drop_gets_one_retry_with_the_browser_agent() {
        let resolver = FakeResolver::new().with("waf.test", &["203.0.113.2"]);
        let seen_agents: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let prober = |scheme: &str, _host: &str, agent: &str| {
            seen_agents
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(agent.to_string());
            let _ = scheme;
            if agent != BROWSER_USER_AGENT {
                ProbeHit::failure(ProbeFailure::Timeout)
            } else {
                hit(200, "ok")
            }
        };
        let result = run(&["waf.test"], &Options::default(), &resolver, &prober);
        assert_eq!(result.hosts[0].status, "alive");
        let agents = seen_agents
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(agents.len(), 2, "one drop, one retry");
        assert_eq!(agents[1], BROWSER_USER_AGENT);
    }

    #[test]
    fn an_unresolvable_name_is_dead_and_a_recorded_one_is_dns_only() {
        let resolver = FakeResolver::new()
            .with_records("mail.test", "MX", &["mx1.example"])
            .with_records("mail.test", "TXT", &["v=spf1"]);
        let prober = scripted_prober(BTreeMap::new());
        let result = run(
            &["gone.test", "mail.test"],
            &Options::default(),
            &resolver,
            &prober,
        );

        let gone = &result.hosts[0];
        assert_eq!(gone.status, "dead");
        assert_eq!(gone.reason, "nxdomain");

        let mail = &result.hosts[1];
        assert_eq!(mail.status, "dns_only");
        assert_eq!(
            mail.reason, "no address; records present: MX,TXT",
            "the record keys are sorted, the reason names them"
        );
        assert_eq!(mail.dns_records["MX"], vec!["mx1.example"]);
    }

    #[test]
    fn a_dangling_cname_is_reported_with_its_takeover_opinion() {
        let resolver = FakeResolver::new().with_cname("lost.test", "d999.github.io");
        let target = |_name: &str| TargetState::Nxdomain;
        let prober = scripted_prober(BTreeMap::new());
        let mut suite = probes(&resolver, &prober);
        suite.takeover_target = Some(&target);
        let result = check(
            "test",
            &["lost.test".to_string()],
            &Options::default(),
            &suite,
        );

        let host = &result.hosts[0];
        assert_eq!(host.status, "dangling");
        assert_eq!(host.takeover_provider, "GitHub Pages");
        assert!(host.takeover_claimable && host.takeover_vulnerable);
        assert_eq!(host.reason, "dangling cname -> GitHub Pages");
        assert_eq!(
            host.warning,
            "subdomain takeover candidate: lost.test -> GitHub Pages"
        );
        assert_eq!(host.dns_records["CNAME"], vec!["d999.github.io"]);
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("takeover candidate")),
            "the host warning folds into the run's warnings"
        );
    }

    #[test]
    fn a_catch_all_vhost_is_a_clone_by_response_and_by_address() {
        let resolver = FakeResolver::new()
            .with("a.test", &["203.0.113.5"])
            .with("b.test", &["203.0.113.9"]);
        let prober = scripted_prober(BTreeMap::from([
            (("https".into(), "a.test".into()), Ok(hit(200, "catch-all"))),
            (
                ("https".into(), "b.test".into()),
                Err("refused".to_string()),
            ),
            (("http".into(), "b.test".into()), Err("refused".to_string())),
        ]));
        let options = Options {
            wildcard: Some(WildcardMatcher {
                ips: ["203.0.113.9".to_string()].into_iter().collect(),
                status_code: 200,
                response_hash: hex_digest(b"catch-all"),
                content_length: 9,
            }),
            ..Options::default()
        };
        let result = run(&["a.test", "b.test"], &options, &resolver, &prober);

        assert_eq!(result.hosts[0].status, "wildcard_clone", "by response");
        assert_eq!(
            result.hosts[1].status, "wildcard_clone",
            "by dns-only match"
        );
        assert!(alive_seeds(&result).is_empty(), "a clone is never crawled");
    }

    #[test]
    fn duplicates_and_junk_are_counted_and_sorted_not_probed() {
        let resolver = FakeResolver::new().with("b.test", &["203.0.113.1"]);
        let prober = scripted_prober(BTreeMap::new());
        let result = run(
            &["b.test", "B.TEST", "*.wild.test", "", "b.test/"],
            &Options::default(),
            &resolver,
            &prober,
        );
        assert_eq!(result.hosts.len(), 1, "one probe, four skips");
        assert!(result
            .warnings
            .contains(&"skipped 2 duplicate host name(s)".to_string()));
        assert!(result
            .warnings
            .contains(&"skipped 2 invalid host name(s)".to_string()));
    }

    #[test]
    fn a_cancelled_run_marks_the_rest_not_checked() {
        let resolver = FakeResolver::new()
            .with("a.test", &["203.0.113.1"])
            .with("b.test", &["203.0.113.2"]);
        let prober = scripted_prober(BTreeMap::new());
        let cancelled = std::sync::atomic::AtomicBool::new(true);
        let is_cancelled = move || cancelled.load(std::sync::atomic::Ordering::Relaxed);
        let mut suite = probes(&resolver, &prober);
        suite.cancelled = &is_cancelled;
        let result = check(
            "test",
            &["a.test".to_string(), "b.test".to_string()],
            &Options::default(),
            &suite,
        );
        assert!(result.hosts.iter().all(|host| host.status == "not_checked"));
        assert!(result
            .warnings
            .contains(&"run cancelled before all hosts were checked".to_string()));
        assert_eq!(result.counts.not_checked, 2);
    }

    #[test]
    fn an_open_alternative_port_is_swept_recorded_and_tls_analysed() {
        let resolver = FakeResolver::new().with("api.test", &["203.0.113.3"]);
        let prober = scripted_prober(BTreeMap::new());
        let swept: Mutex<Vec<i64>> = Mutex::new(Vec::new());
        let sweep = move |_address: &str, ports: &[i64]| {
            swept
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend(ports.to_vec());
            vec![8443]
        };
        let analyze =
            move |_host: &str, port: u16| Some(serde_json::json!({ "port": port, "valid": true }));
        let mut suite = probes(&resolver, &prober);
        suite.port_sweep = Some(&sweep);
        suite.tls_analyze = Some(&analyze);
        let result = check(
            "test",
            &["api.test".to_string()],
            &Options::default(),
            &suite,
        );

        let host = &result.hosts[0];
        assert_eq!(host.status, "no_http");
        assert_eq!(host.open_ports, vec![8443]);
        assert_eq!(
            host.reason,
            "dns ok; https=refused http=refused; open ports [8443]"
        );
        assert!(host.tls_info.is_some(), "an open TLS port gets analysed");
    }

    #[test]
    fn findings_come_from_the_response_already_in_hand() {
        let resolver = FakeResolver::new().with("h.test", &["203.0.113.4"]);
        // A session cookie without Secure/HttpOnly is two findings, per host.
        let prober = move |scheme: &str, host: &str, _agent: &str| {
            if (scheme, host) == ("https", "h.test") {
                ProbeHit {
                    ok: true,
                    code: 200,
                    location: String::new(),
                    tls_valid: true,
                    reason: "http 200".into(),
                    fail: None,
                    headers: vec![("Set-Cookie".to_string(), "sid=abc; Path=/".to_string())],
                    body: b"body".to_vec(),
                }
            } else {
                refused()
            }
        };
        let result = run(&["h.test"], &Options::default(), &resolver, &prober);
        assert!(
            !result.findings.is_empty(),
            "cookie findings travel with the run, not the host row"
        );
        assert!(result
            .findings
            .iter()
            .all(|finding| finding.host == "h.test" && finding.url == "https://h.test/"));
    }

    #[test]
    fn the_ech_pass_asks_alive_hosts_only_and_respects_the_cap() {
        let mut resolver = FakeResolver::new();
        let mut script = BTreeMap::new();
        for index in 0..12 {
            let host = format!("h{index}.test");
            resolver = resolver.with(&host, &["203.0.113.1"]);
            script.insert(("https".to_string(), host), Ok(hit(200, "ok")));
        }
        let prober = scripted_prober(script);
        let asked: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let lookup = |host: &str| {
            asked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(host.to_string());
            Ok(true)
        };
        let mut suite = probes(&resolver, &prober);
        suite.ech_lookup = Some(&lookup);
        let options = Options {
            max_ech_lookups: 5,
            ..Options::default()
        };
        let hosts: Vec<String> = (0..12).map(|index| format!("h{index}.test")).collect();
        let result = check("test", &hosts, &options, &suite);
        let asked = asked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(asked.len(), 5, "the cap bounds the pass");
        assert!(result.hosts.iter().take(5).all(|host| host.ech_adserved));
        assert!(result.hosts.iter().skip(5).all(|host| !host.ech_adserved));
    }

    #[test]
    fn a_transient_dns_failure_retries_before_giving_up() {
        struct Flaky {
            attempts: AtomicUsize,
        }
        impl NameResolver for Flaky {
            fn lookup_host(&self, _host: &str) -> Result<Vec<String>, DnsFailure> {
                let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
                if attempt == 0 {
                    Err(DnsFailure::Timeout)
                } else {
                    Ok(vec!["203.0.113.7".to_string()])
                }
            }
            fn lookup_cname(&self, _host: &str) -> Option<String> {
                None
            }
            fn lookup_records(&self, _host: &str) -> BTreeMap<String, Vec<String>> {
                BTreeMap::new()
            }
        }
        let flaky = Flaky {
            attempts: AtomicUsize::new(0),
        };
        let prober = scripted_prober(BTreeMap::from([(
            ("https".into(), "flaky.test".into()),
            Ok(hit(200, "ok")),
        )]));
        let cancelled: fn() -> bool = never_cancelled;
        let suite = Probes {
            resolver: &flaky,
            probe: &prober,
            tls_analyze: None,
            port_sweep: None,
            takeover_target: None,
            ech_lookup: None,
            progress: None,
            cancelled: &cancelled,
        };
        let result = check(
            "test",
            &["flaky.test".to_string()],
            &Options::default(),
            &suite,
        );
        assert_eq!(result.hosts[0].status, "alive");
        assert_eq!(flaky.attempts.load(Ordering::Relaxed), 2, "one retry");
    }

    #[test]
    fn progress_is_called_after_each_host() {
        let resolver = FakeResolver::new()
            .with("a.test", &["203.0.113.1"])
            .with("b.test", &["203.0.113.2"]);
        let prober = scripted_prober(BTreeMap::from([
            (("https".into(), "a.test".into()), Ok(hit(200, "ok"))),
            (("https".into(), "b.test".into()), Ok(hit(200, "ok"))),
        ]));
        let calls: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
        let progress = |done: usize, total: usize| {
            calls
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((done, total));
        };
        let mut suite = probes(&resolver, &prober);
        suite.progress = Some(&progress);
        check(
            "test",
            &["a.test".to_string(), "b.test".to_string()],
            &Options::default(),
            &suite,
        );
        let calls = calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(calls.len(), 2);
        assert_eq!(calls.iter().map(|(done, _)| *done).max(), Some(2));
        assert!(calls.iter().all(|(_, total)| *total == 2));
    }
}
