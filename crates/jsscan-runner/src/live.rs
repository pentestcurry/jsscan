//! The liveness stage: which of the discovered names answer, and what they answered with.
//!
//! Portfolio of the Go stage's decisions, with the omissions named. A host is alive when it
//! resolves and either scheme answers; a name that resolves but never answers is `no_http`
//! (a firewall or a non-HTTP service, not a dead name); a name that does not resolve is
//! `dead`. A response matching the wildcard profile is a clone, not a host: a catch-all
//! vhost answering for every name would otherwise make every name look live.
//!
//! **Not ported here:** TTL, CNAME chains, the port sweep, TLS validity and the tech-hint
//! extractor. Those need a DNS client that reports record data and a certificate verifier;
//! the fields are omitted rather than guessed, and a reader can tell an absent field from a
//! wrong one.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::time::Instant;

use jsscan_core::model::HostRow;
use jsscan_crawl::fetch::Fetched;

#[derive(Debug, Default)]
pub struct LiveOutcome {
    pub hosts: Vec<HostRow>,
    pub alive: Vec<String>,
    pub counts: BTreeMap<String, i64>,
}

/// Probe every seed host, returning its row and the names a crawl should visit.
pub fn run_live<F, R>(domain: &str, seeds: &[String], fetch: &mut F, resolve: &R) -> LiveOutcome
where
    F: FnMut(&str) -> io::Result<Fetched>,
    R: Fn(&str) -> Vec<String> + ?Sized,
{
    let mut outcome = LiveOutcome::default();
    let mut seen = HashSet::new();
    let wildcard = wildcard_profile(domain, seeds, fetch, resolve);

    for seed in seeds {
        let Some(host) = normalize(seed) else {
            continue;
        };
        if !seen.insert(host.clone()) {
            continue;
        }

        let started = Instant::now();
        let mut row = HostRow {
            host: host.clone(),
            ..HostRow::default()
        };
        let ips = resolve(&host);
        row.ips = ips.clone();
        if ips.is_empty() {
            row.status = "dead".into();
            row.reason = "dns error".into();
            row.elapsed_ms = started.elapsed().as_millis() as i64;
            finish(&mut outcome, row);
            continue;
        }

        let mut last_failure = None;
        let mut answered = false;
        for scheme in ["https", "http"] {
            match fetch(&format!("{scheme}://{host}/")) {
                Ok(response) => {
                    answered = true;
                    row.code = response.status as i64;
                    row.location = header(&response, "location");
                    row.response_hash = response.body_hash.clone();
                    row.content_length = response.body.len() as i64;
                    row.reason = format!("http {}", response.status);
                    if is_wildcard_http_match(
                        row.code,
                        &row.response_hash,
                        row.content_length,
                        wildcard.as_ref(),
                    ) {
                        row.status = "wildcard_clone".into();
                    } else {
                        row.status = "alive".into();
                    }
                    break;
                }
                Err(error) => last_failure = Some(classify(&error)),
            }
        }
        if !answered {
            row.status = "no_http".into();
            row.reason = last_failure.unwrap_or("error").to_string();
        }
        row.elapsed_ms = started.elapsed().as_millis() as i64;
        finish(&mut outcome, row);
    }

    outcome
}

fn finish(outcome: &mut LiveOutcome, row: HostRow) {
    *outcome.counts.entry(row.status.clone()).or_insert(0) += 1;
    *outcome.counts.entry("total".to_string()).or_insert(0) += 1;
    if row.status == "alive" {
        outcome.alive.push(row.host.clone());
    }
    outcome.hosts.push(row);
}

/// A catch-all vhost answers for a name that was never enumerated. Probing one random label
/// before the estate is the only way to tell a clone from a real host.
fn wildcard_profile<F, R>(
    domain: &str,
    seeds: &[String],
    fetch: &mut F,
    resolve: &R,
) -> Option<WildcardProfile>
where
    F: FnMut(&str) -> io::Result<Fetched>,
    R: Fn(&str) -> Vec<String> + ?Sized,
{
    if domain.is_empty() {
        return None;
    }
    let probe = format!("jsscan-wildcard-{}.{}", random_suffix(), domain);
    if resolve(&probe).is_empty() {
        return None;
    }
    // A wildcard profile built from the same response for both schemes: the clone rule
    // compares a fingerprint, so one probe is enough.
    let _ = seeds;
    match fetch(&format!("https://{probe}/")) {
        Ok(response) => Some(WildcardProfile {
            status: response.status as i64,
            hash: response.body_hash,
            length: response.body.len() as i64,
        }),
        Err(_) => None,
    }
}

/// The catch-all fingerprint. The rule compares the response (status, hash, length), not
/// the address: a real host behind the same edge shares the wildcard's IP, so an
/// address-only rule would call every peer a clone.
#[derive(Debug)]
struct WildcardProfile {
    status: i64,
    hash: String,
    length: i64,
}

fn is_wildcard_http_match(
    code: i64,
    hash: &str,
    length: i64,
    profile: Option<&WildcardProfile>,
) -> bool {
    let Some(profile) = profile else {
        return false;
    };
    if code != profile.status {
        return false;
    }
    if !profile.hash.is_empty() && hash == profile.hash {
        return true;
    }
    if profile.length > 0 && length > 0 {
        let difference = (length - profile.length).abs() as f64;
        return difference <= profile.length as f64 * 0.02;
    }
    false
}

/// Name normalisation for the stage: lowercase, no scheme/path/port, no pattern.
fn normalize(raw: &str) -> Option<String> {
    let mut host = raw.trim().to_lowercase();
    if let Some(index) = host.find("://") {
        host = host[index + 3..].to_string();
    }
    if let Some(index) = host.find(['/', '?', '#']) {
        host.truncate(index);
    }
    if let Some((head, _)) = host.rsplit_once(':') {
        host = head.to_string();
    }
    host = host.trim_end_matches('.').to_string();
    if host.is_empty() || host.starts_with("*.") || host.starts_with('[') || host.contains(' ') {
        return None;
    }
    Some(host)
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

fn classify(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timeout",
        io::ErrorKind::ConnectionReset => "reset",
        io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe => "reset",
        _ => {
            if error.to_string().to_lowercase().contains("tls") {
                "tls-error"
            } else {
                "error"
            }
        }
    }
}

/// The production resolver: the system resolver, returning addresses as strings.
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

/// Probe, save and return the hosts a crawl should visit.
pub fn stage<F>(
    store: &jsscan_store::Store,
    scan_id: &str,
    domain: &str,
    seeds: &[String],
    resolve: &(dyn Fn(&str) -> Vec<String> + Send + Sync),
    fetch: &mut F,
) -> anyhow::Result<LiveOutcome>
where
    F: FnMut(&str) -> io::Result<Fetched>,
{
    let outcome = run_live(domain, seeds, fetch, resolve);
    jsscan_store::hosts::save_live(store, scan_id, &outcome.counts, &outcome.hosts)?;
    Ok(outcome)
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

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn an_unresolvable_name_is_dead_and_a_silent_one_is_no_http() {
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
        let outcome = run_live(
            "test",
            &["gone.test".into(), "silent.test".into()],
            &mut fetch,
            &resolve,
        );

        let gone = outcome
            .hosts
            .iter()
            .find(|h| h.host == "gone.test")
            .expect("gone");
        assert_eq!(gone.status, "dead");
        let silent = outcome
            .hosts
            .iter()
            .find(|h| h.host == "silent.test")
            .expect("silent");
        assert_eq!(silent.status, "no_http");
        assert_eq!(silent.reason, "refused");
        assert_eq!(outcome.counts["total"], 2);
        assert!(outcome.alive.is_empty());
    }

    #[test]
    fn an_answering_name_is_alive_with_its_status_and_length() {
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
        let outcome = run_live("test", &["a.test".into()], &mut fetch, &resolve);

        let host = &outcome.hosts[0];
        assert_eq!(host.status, "alive");
        assert_eq!(host.code, 200);
        assert_eq!(host.content_length, 5);
        assert_eq!(host.response_hash, "hash-1");
        assert_eq!(host.location, "/next");
        assert_eq!(outcome.alive, vec!["a.test"]);
    }

    #[test]
    fn a_catch_all_vhost_is_a_clone_not_a_host() {
        // The wildcard probe and every host answer identically.
        let mut fetch =
            |_url: &str| -> io::Result<Fetched> { Ok(response(200, "catch-all", "same")) };
        let resolve = |_host: &str| -> Vec<String> { vec!["203.0.113.5".into()] };
        let outcome = run_live(
            "test",
            &["a.test".into(), "b.test".into()],
            &mut fetch,
            &resolve,
        );
        assert!(outcome.hosts.iter().all(|h| h.status == "wildcard_clone"));
        assert!(
            outcome.alive.is_empty(),
            "a clone must not be crawled as alive"
        );
    }

    #[test]
    fn normalising_refuses_patterns_and_keeps_hosts() {
        assert_eq!(normalize(" HTTPS://A.Test:8443/x "), Some("a.test".into()));
        assert_eq!(normalize("*.a.test"), None);
        assert_eq!(normalize(""), None);
    }
}
