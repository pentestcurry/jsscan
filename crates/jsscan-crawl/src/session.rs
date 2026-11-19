//! A scan's HTTP session: one live connection per scheme+host, reused.
//!
//! The measurement said the crawl pays a DNS lookup and a TLS handshake per page. The
//! cache fixed the lookup (p50 942 ms → 160 ms); this fixes the handshake by keeping the
//! connection. `Connection` owns the unread bytes, so a reused socket cannot lose the
//! start of the next response — that was the prerequisite, not a nicety.
//!
//! Rules that are not performance:
//!
//! - A pooled connection that returns an IO error is **discarded**, never retried on:
//!   half-closed sockets produce exactly this kind of intermittent garbage.
//! - `http` and `https` are separate keys. One key per host would send plaintext to a
//!   TLS port the first time a site served both.
//! - Redirects are followed before the connection is returned to the pool, because the
//!   next hop may be a different host with a different connection.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use jsscan_net::client::ClientProfile;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, StreamOwned};
use url::Url;

use crate::connect::connect;
use crate::connection::Connection;
use crate::crawl::follow;
use crate::fetch::{Fetched, DOCUMENT_CAP, PAGE_CAP};
use crate::pool::Pool;
use crate::request::build_headers;
use crate::tls::client_config;

/// A plaintext or TLS socket, so one pool can hold both.
pub enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(stream) => stream.read(buffer),
            Stream::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(stream) => stream.write(buffer),
            Stream::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(stream) => stream.flush(),
            Stream::Tls(stream) => stream.flush(),
        }
    }
}

impl Stream {
    /// The certificate chain the peer presented, when the stream speaks TLS.
    ///
    /// The handshake accepted any certificate (the target stages record validity as a
    /// finding rather than refusing), so the chain is unverified bytes — the caller
    /// decides what it means.
    pub fn peer_certificates(&self) -> Option<Vec<CertificateDer<'static>>> {
        match self {
            Stream::Plain(_) => None,
            Stream::Tls(stream) => Some(stream.conn.peer_certificates()?.to_vec()),
        }
    }
}

/// Connections for one scan.
pub struct Session {
    pool: Pool<Connection<Stream>>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self { pool: Pool::new() }
    }

    /// Connections opened so far, for the timing report.
    pub fn opens(&self) -> usize {
        self.pool.opens()
    }

    /// Reuses so far.
    pub fn reuses(&self) -> usize {
        self.pool.reuses()
    }

    /// Fetch a URL, following same-host redirects.
    pub fn fetch(
        &mut self,
        url: &str,
        profile: &ClientProfile,
        user_agent: &str,
    ) -> io::Result<Fetched> {
        self.fetch_with_headers(url, profile, user_agent, &[])
    }

    /// Fetch a URL with additional request headers.
    ///
    /// The auth-diff pass needs the same request sent twice with different credentials,
    /// and the only thing that may differ between the two is the headers. Appending here
    /// — after the profile's own headers are built — is what keeps the two requests
    /// otherwise identical, which is the whole basis of the comparison.
    pub fn fetch_with_headers(
        &mut self,
        url: &str,
        profile: &ClientProfile,
        user_agent: &str,
        extra: &[(String, String)],
    ) -> io::Result<Fetched> {
        let mut current = url.to_string();
        let mut hops = 0;

        loop {
            let response = self.fetch_once(&current, profile, user_agent, extra)?;
            match follow(response.status, response.header("location"), &current, hops) {
                Some(next) => {
                    current = next;
                    hops += 1;
                }
                None => return Ok(response),
            }
        }
    }

    /// One verification probe: method, optional body, no redirect, error body kept.
    ///
    /// Deliberately not `fetch_with_headers`. Two differences matter:
    ///
    /// - **The body survives a non-2xx status.** The verifier's rejection rule is the
    ///   provider's own error body, so the one response the crawl discards is the one
    ///   this needs.
    /// - **Redirects are not followed.** A Discord webhook URL is the credential, and a
    ///   redirect would move the probe to a host the allowlist never saw.
    pub fn probe(
        &mut self,
        method: &str,
        url: &str,
        profile: &ClientProfile,
        user_agent: &str,
        extra: &[(String, String)],
        body: &[u8],
    ) -> io::Result<Fetched> {
        self.probe_with_certs(method, url, profile, user_agent, extra, body)
            .map(|(fetched, _)| fetched)
    }

    /// One verification probe, also returning the certificate chain the peer
    /// presented.
    ///
    /// The live stage needs the chain to decide `tls_valid` — whether the
    /// certificate the host served is one a browser would accept — and the probe
    /// connection is the only place that chain exists. Everything else is
    /// `probe` exactly.
    pub fn probe_with_certs(
        &mut self,
        method: &str,
        url: &str,
        profile: &ClientProfile,
        user_agent: &str,
        extra: &[(String, String)],
        body: &[u8],
    ) -> io::Result<(Fetched, Option<Vec<CertificateDer<'static>>>)> {
        let parsed = Url::parse(url)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let host = parsed.host_str().unwrap_or_default().to_string();
        let key = Pool::<Stream>::key(parsed.scheme(), &host);

        let mut headers = build_headers(profile, url, user_agent);
        for (name, value) in extra {
            headers.push((name.as_str(), value.clone()));
        }

        let cap = jsscan_secrets::verify::BODY_CAP;
        let opens_before = self.pool.opens();
        let result = {
            let connection = self.pool.get_or_open(&key, || open(url, profile))?;
            let sent = connection.send(method, url, &headers, body, cap, true);
            let certs = connection.stream().peer_certificates();
            (sent, certs)
        };
        remember_reuse(self.pool.opens() == opens_before);

        let (response, certs) = result;
        match response {
            Ok(fetched) => Ok((fetched, certs)),
            Err(error) => {
                self.pool.discard(&key);
                Err(error)
            }
        }
    }

    fn fetch_once(
        &mut self,
        url: &str,
        profile: &ClientProfile,
        user_agent: &str,
        extra: &[(String, String)],
    ) -> io::Result<Fetched> {
        let parsed = Url::parse(url)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let host = parsed.host_str().unwrap_or_default().to_string();
        let key = Pool::<Stream>::key(parsed.scheme(), &host);

        let mut headers = build_headers(profile, url, user_agent);
        // Caller-supplied headers last, so a credential is not silently overridden by
        // the profile's default for the same name.
        for (name, value) in extra {
            headers.push((name.as_str(), value.clone()));
        }
        // The point of the pool: say so on the wire, or the server closes anyway.
        for (name, value) in headers.iter_mut() {
            if *name == "connection" {
                *value = "keep-alive".to_string();
            }
        }

        let cap = if url.ends_with(".js")
            || url.ends_with(".json")
            || parsed.path().is_empty()
            || parsed.path() == "/"
        {
            DOCUMENT_CAP
        } else {
            PAGE_CAP
        };

        let opens_before = self.pool.opens();
        let result = {
            let connection = self.pool.get_or_open(&key, || open(url, profile))?;
            connection.fetch("GET", url, &headers, cap)
        };
        // Recorded for the timing report: a slow sample that reused a connection means
        // the pool is churning, not that the network is slow.
        remember_reuse(self.pool.opens() == opens_before);

        match result {
            Ok(response) => Ok(response),
            Err(error) => {
                self.pool.discard(&key);
                Err(error)
            }
        }
    }
}

/// Open a fresh connection for a URL.
///
/// Public because the live stage's probe is one guarded socket per request — Go's
/// `DisableKeepAlives` — and builds the same connection the pool would, without one.
pub fn open(url: &str, profile: &ClientProfile) -> io::Result<Connection<Stream>> {
    let parsed = Url::parse(url)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let socket = connect(url)?;

    // Apply the response-header timeout as a socket read/write timeout so that a
    // server which accepts the TCP connection but never sends a byte cannot stall a
    // worker thread indefinitely. `connect` already enforced the dial timeout; this
    // covers the read phase that follows.
    if let Some(timeout) = profile.response_header_timeout {
        let _ = socket.set_read_timeout(Some(timeout));
        let _ = socket.set_write_timeout(Some(timeout));
    }

    if parsed.scheme() != "https" {
        return Ok(Connection::new(Stream::Plain(socket)));
    }

    let host = parsed.host_str().unwrap_or_default().to_string();
    let server_name = ServerName::try_from(host)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let config = Arc::new(client_config(profile.insecure_skip_verify, false));
    let connection = ClientConnection::new(config, server_name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;

    Ok(Connection::new(Stream::Tls(Box::new(StreamOwned::new(
        connection, socket,
    )))))
}

thread_local! {
    static LAST_REUSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn remember_reuse(reused: bool) {
    LAST_REUSE.with(|cell| cell.set(reused));
}

/// Did the last fetch on this thread reuse a pooled connection?
///
/// Thread-local rather than returned, because the value has to cross the injected
/// fetch closure without changing its signature — every caller and test would otherwise
/// have to carry a flag it does not care about.
pub fn last_was_reuse() -> bool {
    LAST_REUSE.with(|cell| cell.get())
}
