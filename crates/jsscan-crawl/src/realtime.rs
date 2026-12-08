//! WebSocket handshake probing for `ws-discovery` rows.
//!
//! Discovery is passive: the parser records what a bundle names. This is the
//! opt-in active half: one HTTP upgrade request per endpoint, **no frames ever
//! sent**, and the socket dropped right after the status line. A `101` is the
//! only proof of a live channel; `401`/`403` is a wall; everything else is
//! refused. The dial goes through the same guarded connection as the crawl.

use jsscan_net::client::{profile, ClientProfile, Stage};

use crate::fetch::Fetched;
use crate::session::open;

/// Most endpoints one pass may dial.
pub const WS_PROBE_CAP: usize = 100;
/// The handshake head is small; anything larger is not a websocket answer.
const WS_HEAD_CAP: usize = 64 * 1024;

/// What the upgrade answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsVerdict {
    Connected,
    AuthRequired,
    Refused,
    TlsError,
}

impl WsVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            WsVerdict::Connected => "connected",
            WsVerdict::AuthRequired => "auth_required",
            WsVerdict::Refused => "refused",
            WsVerdict::TlsError => "tls_error",
        }
    }
}

/// The URL to dial for a stored row.
///
/// An absolute `ws(s)://` is kept, an `http(s)://` is rewritten to its ws
/// equivalent (socket.io is often handed the page origin), and a relative path
/// is rooted at the row's host — `wss` when that host answered HTTPS, `ws`
/// otherwise.
pub fn probe_url(host: &str, stored: &str, https: bool) -> String {
    if let Some(rest) = stored.strip_prefix("https://") {
        return format!("wss://{rest}");
    }
    if let Some(rest) = stored.strip_prefix("http://") {
        return format!("ws://{rest}");
    }
    if stored.starts_with("ws://") || stored.starts_with("wss://") {
        return stored.to_string();
    }
    let scheme = if https { "wss" } else { "ws" };
    let path = if stored.is_empty() {
        "/".to_string()
    } else if stored.starts_with('/') {
        stored.to_string()
    } else {
        format!("/{stored}")
    };
    format!("{scheme}://{host}{path}")
}

/// The upgrade request's headers. `host` is the request builder's job.
pub fn handshake_headers() -> Vec<(&'static str, String)> {
    vec![
        ("upgrade", "websocket".to_string()),
        ("connection", "Upgrade".to_string()),
        ("sec-websocket-version", "13".to_string()),
        ("sec-websocket-key", ws_key()),
    ]
}

/// A 16-byte client key, base64 as RFC 6455 requires.
fn ws_key() -> String {
    use base64::Engine;
    use std::io::Read;

    let mut bytes = [0u8; 16];
    match std::fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes)) {
        Ok(()) => {}
        Err(_) => {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0);
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = ((nanos >> ((index % 16) * 8)) as u8) ^ (index as u8);
            }
        }
    }
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The TCP/TLS target: the connection layer only treats `https` as TLS, so a
/// `wss` URL is opened as its `https` equivalent while the request keeps `wss`.
fn connect_url(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = url.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        url.to_string()
    }
}

/// The pure half: map one handshake answer (or transport error) to a verdict.
pub fn probe_with(
    url: &str,
    send: &mut dyn FnMut(&str, &[(&str, String)]) -> Result<Fetched, String>,
) -> (WsVerdict, String) {
    let headers = handshake_headers();
    match send(url, &headers) {
        Ok(fetched) => match fetched.status {
            101 => (
                WsVerdict::Connected,
                "101 switching protocols".to_string(),
            ),
            401 | 403 => (
                WsVerdict::AuthRequired,
                format!("handshake HTTP {}", fetched.status),
            ),
            status => (WsVerdict::Refused, format!("handshake HTTP {status}")),
        },
        Err(error) => {
            let lower = error.to_lowercase();
            if lower.contains("tls") || lower.contains("certificate") || lower.contains("handshake")
            {
                (WsVerdict::TlsError, error)
            } else {
                (WsVerdict::Refused, error)
            }
        }
    }
}

/// The real probe: one guarded connection, one upgrade request, no frames.
pub fn probe(url: &str, auth: &[(String, String)]) -> (WsVerdict, String) {
    let profile: ClientProfile = profile(Stage::Crawl, 1);
    let target = connect_url(url);
    let mut send = |url: &str, headers: &[(&str, String)]| -> Result<Fetched, String> {
        let mut connection = open(&target, &profile).map_err(|error| error.to_string())?;
        let mut all: Vec<(&str, String)> = headers.to_vec();
        for (name, value) in auth {
            all.push((name.as_str(), value.clone()));
        }
        connection
            .send("GET", url, &all, &[], WS_HEAD_CAP, true)
            .map_err(|error| error.to_string())
    };
    probe_with(url, &mut send)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::Head;

    fn answer(status: u16) -> Fetched {
        Fetched {
            status,
            headers: Head {
                status,
                headers: Vec::new(),
            },
            body: Vec::new(),
            body_hash: String::new(),
        }
    }

    #[test]
    fn a_stored_url_is_dialled_as_ws() {
        assert_eq!(
            probe_url("a.test", "wss://a.test/socket", false),
            "wss://a.test/socket"
        );
        assert_eq!(
            probe_url("a.test", "https://a.test/socket", false),
            "wss://a.test/socket"
        );
        assert_eq!(
            probe_url("a.test", "http://a.test/socket", true),
            "ws://a.test/socket"
        );
        assert_eq!(probe_url("a.test", "/events", true), "wss://a.test/events");
        assert_eq!(probe_url("a.test", "events", false), "ws://a.test/events");
        assert_eq!(probe_url("a.test", "", false), "ws://a.test/");
    }

    #[test]
    fn the_handshake_headers_carry_a_real_client_key() {
        use base64::Engine;

        let headers = handshake_headers();
        let get = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_str())
                .unwrap_or("")
        };
        assert_eq!(get("upgrade"), "websocket");
        assert_eq!(get("connection"), "Upgrade");
        assert_eq!(get("sec-websocket-version"), "13");
        let key = base64::engine::general_purpose::STANDARD
            .decode(get("sec-websocket-key"))
            .expect("the key is base64");
        assert_eq!(key.len(), 16, "RFC 6455 wants 16 random bytes");
    }

    #[test]
    fn a_status_maps_to_one_verdict() {
        for (status, want) in [
            (101u16, WsVerdict::Connected),
            (401, WsVerdict::AuthRequired),
            (403, WsVerdict::AuthRequired),
            (404, WsVerdict::Refused),
            (500, WsVerdict::Refused),
        ] {
            let mut send = |_: &str, _: &[(&str, String)]| Ok(answer(status));
            let (verdict, _) = probe_with("ws://a.test/x", &mut send);
            assert_eq!(verdict, want, "status {status}");
        }
    }

    #[test]
    fn a_tls_error_is_not_reported_as_a_refusal() {
        let mut send = |_: &str, _: &[(&str, String)]| {
            Err("tls handshake failed: invalid certificate".to_string())
        };
        let (verdict, detail) = probe_with("wss://a.test/x", &mut send);
        assert_eq!(verdict, WsVerdict::TlsError);
        assert!(detail.contains("certificate"), "{detail}");

        let mut send = |_: &str, _: &[(&str, String)]| Err("connection refused".to_string());
        let (verdict, _) = probe_with("ws://a.test/x", &mut send);
        assert_eq!(verdict, WsVerdict::Refused);
    }
}
