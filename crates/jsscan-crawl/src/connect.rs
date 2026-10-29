//! Dialling a target through the guard.
//!
//! The first half of the client, written with std only so it can be tested without a
//! tokio runtime: parse the endpoint, resolve it **once**, and refuse to connect to
//! anything the guard calls non-public. The hyper/TLS layer goes on top of this, and
//! keeping the two separate means the security-relevant half has tests that cannot be
//! defeated by an async runtime's retry behaviour.
//!
//! The important property is the one the guard already enforces: the address dialled is
//! the address that was checked. Resolving again at connect time is how a rebinding
//! attack succeeds.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use jsscan_net::netguard::{is_public, resolve_public};
use url::Url;

/// The connection timeout the Go dialler uses.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// The host and port a URL wants to reach, with the scheme's default port applied.
pub fn endpoint(url: &str) -> Option<(String, u16)> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_string();
    let port = parsed.port_or_known_default()?;
    Some((host, port))
}

/// Resolve and connect, dialling only addresses the guard approved.
///
/// Sequential, first success wins: the address that answers must be one that was
/// checked, so there is no racing and no second lookup.
pub fn connect(url: &str) -> io::Result<TcpStream> {
    let (host, port) = endpoint(url)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("not a URL: {url}")))?;
    let addresses = resolve_cached(&host)?;

    let mut last_error = None;
    for address in addresses {
        let socket = SocketAddr::new(address, port);
        match TcpStream::connect_timeout(&socket, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("no address to dial")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scheme_default_port_applies() {
        assert_eq!(
            endpoint("https://a.test/x"),
            Some(("a.test".to_string(), 443))
        );
        assert_eq!(
            endpoint("http://a.test/x"),
            Some(("a.test".to_string(), 80))
        );
        assert_eq!(
            endpoint("https://a.test:8443/x"),
            Some(("a.test".to_string(), 8443))
        );
    }

    #[test]
    fn a_non_url_is_refused_rather_than_guessed() {
        assert_eq!(endpoint("not a url"), None);
        assert_eq!(endpoint(""), None);
    }

    #[test]
    fn connecting_to_loopback_is_refused_by_the_guard_before_a_packet_moves() {
        let error = connect("http://127.0.0.1:9/").expect_err("guard must refuse");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    }

    #[test]
    fn connecting_to_a_private_literal_is_refused() {
        let error = connect("http://192.168.1.1/").expect_err("guard must refuse");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    }
}

/// How long a resolved host is trusted.
const RESOLVE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// Host → (addresses, when they were resolved). The tuple is the cache's whole value, so
/// it gets a name rather than being spelled out in both the accessor and its `static`.
type ResolveCache =
    std::sync::Mutex<std::collections::HashMap<String, (Vec<IpAddr>, std::time::Instant)>>;

fn cache() -> &'static ResolveCache {
    static CACHE: std::sync::OnceLock<ResolveCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// A cached lookup, **only** if it is fresh and every address is still public.
///
/// The re-check is the whole safety argument: a cache that hands back an address the
/// guard would now refuse turns a performance patch into an SSRF hole. The cache holds
/// approved answers; it does not grant approval.
pub fn cached(host: &str) -> Option<Vec<IpAddr>> {
    let guard = cache().lock().ok()?;
    let (addresses, resolved_at) = guard.get(host)?;
    if resolved_at.elapsed() >= RESOLVE_TTL {
        return None;
    }
    if !addresses.iter().all(|address| is_public(*address)) {
        return None;
    }
    Some(addresses.clone())
}

/// Record an approved answer.
pub fn remember(host: &str, addresses: &[IpAddr]) {
    if let Ok(mut guard) = cache().lock() {
        guard.insert(
            host.to_string(),
            (addresses.to_vec(), std::time::Instant::now()),
        );
    }
}

/// Empty the cache. Tests only: a live scan never needs to.
pub fn forget_all() {
    if let Ok(mut guard) = cache().lock() {
        guard.clear();
    }
}

/// Resolve through the cache, so a crawl of one host does not pay a cold lookup per
/// page. The first lookup is the guard's; later ones reuse it for a minute.
pub fn resolve_cached(host: &str) -> std::io::Result<Vec<IpAddr>> {
    if let Some(addresses) = cached(host) {
        return Ok(addresses);
    }
    let addresses = resolve_public(host)?;
    remember(host, &addresses);
    Ok(addresses)
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    /// The cache is process-wide, so tests that use it must not run concurrently:
    /// one test calling `forget_all` would erase another's entries mid-assertion.
    fn lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // Tests share one process-wide cache and run in parallel, so they must not clear it
    // for each other: every test uses hosts nothing else names.

    #[test]
    fn a_remembered_host_is_served_from_the_cache() {
        let _guard = lock();
        remember("cached.one.test", &[address("93.184.216.34")]);
        assert_eq!(
            cached("cached.one.test"),
            Some(vec![address("93.184.216.34")])
        );
        assert_eq!(
            cached("cached.never.test"),
            None,
            "an unremembered host misses"
        );
    }

    #[test]
    fn a_cached_blocked_address_is_never_returned() {
        let _guard = lock();
        // Nothing should ever store this, but if it did, the re-check must catch it.
        remember("poisoned.test", &[address("127.0.0.1")]);
        assert_eq!(
            cached("poisoned.test"),
            None,
            "the guard is re-applied on read"
        );
    }

    #[test]
    fn hosts_do_not_share_entries() {
        let _guard = lock();
        remember("one.test", &[address("93.184.216.34")]);
        remember("two.test", &[address("1.1.1.1")]);
        assert_eq!(cached("one.test"), Some(vec![address("93.184.216.34")]));
        assert_eq!(cached("two.test"), Some(vec![address("1.1.1.1")]));
        assert_eq!(cached("three.test"), None);
    }

    #[test]
    fn forget_all_empties_the_cache() {
        let _guard = lock();
        remember("forgotten.test", &[address("93.184.216.34")]);
        assert!(cached("forgotten.test").is_some());
        forget_all();
        assert_eq!(cached("forgotten.test"), None);
    }
}
