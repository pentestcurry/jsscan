//! Sending one request through an HTTP proxy.
//!
//! The replay's transport. The operator runs a local intercepting proxy and hands its
//! address to the replay; this module gets the request there. Two shapes, exactly as
//! Go's `http.Transport` speaks them:
//!
//! - **http target** — the request line carries the absolute URI (`GET
//!   http://host/path HTTP/1.1`), because the proxy is the one that resolves the
//!   target's host.
//! - **https target** — a `CONNECT` tunnel first, then the ordinary origin-form
//!   request inside the TLS session.
//!
//! The proxy's reply is read only for its status; the body is drained up to a
//! kilobyte and discarded, because the replay counts sends, not responses.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

use crate::connection::Connection;
use crate::http1::parse_head;
use crate::session::Stream;
use crate::tls::client_config;

/// One request/response round trip through the proxy. The status is the outcome:
/// the replay reports sends, not response bodies.
pub fn send_through_proxy(
    proxy_address: std::net::SocketAddr,
    method: &str,
    url: &str,
    body: &str,
    headers: &[(&str, String)],
) -> Result<u16, String> {
    let parsed = url::Url::parse(url).map_err(|error| format!("target URL parse: {error}"))?;
    let target_host = parsed
        .host_str()
        .ok_or_else(|| "target URL has no host".to_string())?
        .to_string();
    let target_port = parsed.port_or_known_default().unwrap_or(80);
    let secure = parsed.scheme() == "https";

    // The validated loopback address, dialed directly: re-resolving the name at
    // dial time would be a TOCTOU that ships the request to whoever answers DNS.
    let socket =
        TcpStream::connect(proxy_address).map_err(|error| format!("proxy connect: {error}"))?;
    let _ = socket.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = socket.set_write_timeout(Some(Duration::from_secs(10)));

    if !secure {
        // Absolute URI: the proxy, not this client, resolves and dials the target.
        let mut request = format!("{method} {url} HTTP/1.1\r\nhost: {target_host}\r\n");
        request.push_str("user-agent: jsscan/1.0 (authorized security assessment)\r\n");
        request.push_str("connection: close\r\n");
        if !body.is_empty() {
            request.push_str("content-type: application/json\r\n");
            request.push_str(&format!("content-length: {}\r\n", body.len()));
        }
        for (name, value) in headers {
            request.push_str(&format!("{}: {value}\r\n", name));
        }
        request.push_str("\r\n");
        request.push_str(body);

        let mut socket = socket;
        socket
            .write_all(request.as_bytes())
            .map_err(|error| format!("proxy write: {error}"))?;
        let reply = read_reply_head(&mut socket)?;
        let head = parse_head(&reply).map_err(|error| format!("proxy reply: {error}"))?;
        drain(&mut socket);
        return Ok(head.status);
    }

    // CONNECT tunnel, then the ordinary request inside it.
    let authority = format!("{target_host}:{target_port}");
    let connect = format!("CONNECT {authority} HTTP/1.1\r\nhost: {authority}\r\n\r\n");
    let mut socket = socket;
    socket
        .write_all(connect.as_bytes())
        .map_err(|error| format!("proxy write: {error}"))?;
    let reply = read_reply_head(&mut socket)?;
    let tunnel = parse_head(&reply).map_err(|error| format!("proxy CONNECT reply: {error}"))?;
    if !(200..300).contains(&tunnel.status) {
        return Err(format!("proxy refused CONNECT: status {}", tunnel.status));
    }

    let server_name = ServerName::try_from(target_host.clone())
        .map_err(|error| format!("target name: {error}"))?;
    let config = Arc::new(client_config(true, false));
    let connection = ClientConnection::new(config, server_name)
        .map_err(|error| format!("target TLS: {error}"))?;
    let tls = StreamOwned::new(connection, socket);

    let mut connection = Connection::new(Stream::Tls(Box::new(tls)));
    let fetched = connection
        .send(method, url, headers, body.as_bytes(), 1024, true)
        .map_err(|error| format!("{method} {url}: {error}"))?;
    Ok(fetched.status)
}

/// Read to the end of the reply head, bounded the way every other head read here is.
fn read_reply_head(socket: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(buffer);
        }
        if buffer.len() > 64 * 1024 {
            return Err("proxy reply head too large".to_string());
        }
        let read = socket
            .read(&mut chunk)
            .map_err(|error| format!("proxy read: {error}"))?;
        if read == 0 {
            return Err("proxy closed inside the reply head".to_string());
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Consume up to a kilobyte of the body and stop: the replay counts, it does not read.
fn drain(socket: &mut TcpStream) {
    let mut chunk = [0u8; 1024];
    let _ = socket.read(&mut chunk);
}
