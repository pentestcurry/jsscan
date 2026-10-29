//! The whole fetch: guard, TLS, headers, framing.
//!
//! Assembles the four tested pieces — `connect` (guarded dial), `tls` (verifier and
//! ALPN), `request` (headers) and `fetch` (framing) — behind one call.
//!
//! What each layer contributes is worth restating, because a later refactor will be
//! tempted to collapse them:
//!
//! - `connect` resolves **once** and refuses non-public addresses, so the address dialled
//!   is the address checked.
//! - `tls` decides whether certificate identity matters for this stage.
//! - `request` produces the headers a target sees, including the absence of
//!   `Accept-Encoding`.
//! - `fetch` reads and hashes the body, decoding chunked framing first.
//!
//! **Not tested end to end.** A TLS handshake against a local fixture needs a
//! certificate, and generating one means another dependency. The pieces are tested
//! individually and the assembly is not; that is recorded as debt rather than dressed up.

use std::io;
use std::sync::Arc;

use jsscan_net::client::ClientProfile;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use url::Url;

use crate::connect::connect;
use crate::fetch::{fetch_on, Fetched, DOCUMENT_CAP, PAGE_CAP};
use crate::request::build_headers;
use crate::tls::client_config;

/// Does this URL need a TLS handshake?
pub fn needs_tls(url: &str) -> bool {
    Url::parse(url)
        .map(|parsed| parsed.scheme() == "https")
        .unwrap_or(false)
}

/// Fetch a URL, following the crawl's redirect policy.
///
/// The policy itself lives in `crawl::follow` and is tested there; this is the loop
/// that applies it. Without this, a host that redirects `iana.org` to `www.iana.org`
/// yields one URL with status 301 and a scan that reports nothing — the crawl looks
/// empty rather than broken.
pub fn fetch(url: &str, profile: &ClientProfile, user_agent: &str) -> io::Result<Fetched> {
    let mut current = url.to_string();
    let mut hops = 0;

    loop {
        let response = fetch_once(&current, profile, user_agent)?;
        match crate::crawl::follow(response.status, response.header("location"), &current, hops) {
            Some(next) => {
                current = next;
                hops += 1;
            }
            None => return Ok(response),
        }
    }
}

/// Fetch a URL through the guard, with TLS when the scheme asks for it.
fn fetch_once(url: &str, profile: &ClientProfile, user_agent: &str) -> io::Result<Fetched> {
    let parsed = Url::parse(url)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URL has no host"))?
        .to_string();

    let headers = build_headers(profile, url, user_agent);
    // The cap is chosen before the response is known: JavaScript and HTML get the
    // larger window because that is where credentials live, and the path is the only
    // evidence available at this point.
    let cap = if crate::is_js_url(url) || parsed.path().is_empty() || parsed.path() == "/" {
        DOCUMENT_CAP
    } else {
        PAGE_CAP
    };

    let socket = connect(url)?;

    if !needs_tls(url) {
        let mut stream = socket;
        return fetch_on(&mut stream, "GET", url, &headers, cap);
    }

    let server_name = ServerName::try_from(host)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    // h2 is NOT offered yet, whatever the profile says. The client speaks HTTP/1.1
    // only, so offering h2 wins the negotiation on any h2-capable server and then
    // sends a request the peer cannot parse — it closes the connection, which surfaces
    // as "peer closed connection without sending TLS close_notify" (example.com, first
    // live scan). Offering a protocol we cannot speak is worse than not offering it.
    // TODO: offer h2 again once an h2 client exists; until then this diverges from the
    // Go client's ALPN and that is deliberate.
    let _ = profile.offer_http2;
    let config = Arc::new(client_config(profile.insecure_skip_verify, false));
    let connection = ClientConnection::new(config, server_name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let mut stream = StreamOwned::new(connection, socket);

    fetch_on(&mut stream, "GET", url, &headers, cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_net::client::{profile, Stage};

    #[test]
    fn the_scheme_decides_whether_tls_is_used() {
        assert!(needs_tls("https://a.test/x"));
        assert!(!needs_tls("http://a.test/x"));
        assert!(!needs_tls("not a url"));
    }

    #[test]
    fn fetching_a_private_address_is_refused_before_any_packet_moves() {
        let profile = profile(Stage::Crawl, 20);
        let error = fetch("https://127.0.0.1/x", &profile, "ua/1").expect_err("guard refuses");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    }

    #[test]
    fn fetching_a_hostname_that_resolves_privately_is_refused() {
        let profile = profile(Stage::Crawl, 20);
        let error = fetch("http://192.168.1.1/", &profile, "ua/1").expect_err("guard refuses");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    }
}
