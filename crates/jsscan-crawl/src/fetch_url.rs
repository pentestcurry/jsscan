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
use std::time::Duration;

use jsscan_net::client::ClientProfile;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use url::Url;

use crate::connect::connect;
use crate::fetch::{empty_hash, fetch_on, hash_bytes, Fetched, DOCUMENT_CAP, PAGE_CAP};
use crate::http1::Head;
use crate::request::build_headers;
use crate::tls::client_config;

/// The whole-request bound, matching the "hangs forever" symptom the log line
/// exists to diagnose. Connect and the TLS handshake have their own, shorter
/// bounds in the profile; this covers send + response + body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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
    // The synchronous HTTP/1.1 paths have no async timer; the socket timeout is
    // their whole-request bound. The h2 path wraps its exchange in tokio's
    // timeout instead — a std socket timeout does not apply to tokio streams.
    let _ = socket.set_read_timeout(Some(REQUEST_TIMEOUT));
    let _ = socket.set_write_timeout(Some(REQUEST_TIMEOUT));

    if !needs_tls(url) {
        let mut stream = socket;
        return fetch_on(&mut stream, "GET", url, &headers, cap);
    }

    if profile.offer_http2 {
        // H2 enabled via ALPN: the profile offers ["h2", "http/1.1"] and the
        // exchange below speaks whichever the server picked.
        return fetch_tls_alpn(url, socket, host, profile, headers, cap);
    }
    let server_name = ServerName::try_from(host)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let config = Arc::new(client_config(profile.insecure_skip_verify, false));
    let connection = ClientConnection::new(config, server_name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let mut stream = StreamOwned::new(connection, socket);

    fetch_on(&mut stream, "GET", url, &headers, cap)
}

/// TLS plus either HTTP version, chosen by what ALPN negotiated.
///
/// The synchronous `StreamOwned` path can only speak HTTP/1.1, so an h2 offer
/// needs an async exchange: tokio-rustls for the handshake, then hyper's h2 or
/// http1 client connection for the request. The runtime is a thread-local
/// current-thread one — fetches are synchronous callers on worker threads, and
/// one runtime per thread beats one per connection.
#[allow(clippy::expect_used)]
fn fetch_tls_alpn(
    url: &str,
    socket: std::net::TcpStream,
    host: String,
    profile: &ClientProfile,
    headers: Vec<(&str, String)>,
    cap: usize,
) -> io::Result<Fetched> {
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;
    use hyper::Request;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    thread_local! {
        static FETCH_RT: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("fetch runtime");
    }

    FETCH_RT.with(|rt| {
        rt.block_on(async move {
            tokio::time::timeout(REQUEST_TIMEOUT, async move {
                let tcp = TcpStream::from_std(socket)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                let server_name = ServerName::try_from(host).map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
                })?;
                let config = Arc::new(client_config(profile.insecure_skip_verify, true));
                let tls = TlsConnector::from(config)
                    .connect(server_name, tcp)
                    .await
                    .map_err(|error| io::Error::other(error.to_string()))?;
                let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");

                let mut builder = Request::builder().method("GET").uri(url);
                for (name, value) in &headers {
                    builder = builder.header(*name, value);
                }
                let request = builder.body(Empty::<Bytes>::new()).map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
                })?;

                let io = TokioIo::new(tls);
                let response = if negotiated_h2 {
                    let (mut send, connection) =
                        hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                            .await
                            .map_err(|error| io::Error::other(error.to_string()))?;
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    send.send_request(request)
                        .await
                        .map_err(|error| io::Error::other(error.to_string()))?
                } else {
                    let (mut send, connection) = hyper::client::conn::http1::handshake(io)
                        .await
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    send.send_request(request)
                        .await
                        .map_err(|error| io::Error::other(error.to_string()))?
                };

                let status = response.status().as_u16();
                let head = Head {
                    status,
                    headers: response
                        .headers()
                        .iter()
                        .map(|(name, value)| {
                            (
                                name.as_str().to_lowercase(),
                                value.to_str().unwrap_or("").to_string(),
                            )
                        })
                        .collect(),
                };
                if !(200..300).contains(&status) && status != 304 {
                    return Ok(Fetched {
                        status,
                        headers: head,
                        body: Vec::new(),
                        body_hash: empty_hash(),
                    });
                }

                // Same read window as the HTTP/1.1 path: hash the bytes actually
                // read, never more than the cap.
                let mut body = response.into_body();
                let mut buf = Vec::new();
                while buf.len() < cap {
                    match body.frame().await {
                        Some(Ok(frame)) => {
                            if let Some(data) = frame.data_ref() {
                                let take = data.len().min(cap - buf.len());
                                buf.extend_from_slice(&data[..take]);
                                if take < data.len() {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
                let hash = hash_bytes(&buf);
                Ok(Fetched {
                    status,
                    headers: head,
                    body: buf,
                    body_hash: hash,
                })
            })
            .await
            .unwrap_or_else(|_| {
                eprintln!(
                    "crawl: request timed out after {}s: {url}",
                    REQUEST_TIMEOUT.as_secs()
                );
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("request timed out: {url}"),
                ))
            })
        })
    })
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
