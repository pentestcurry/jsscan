//! The dashboard server: routing and responses.
//!
//! The router is a pure function so the routing table can be tested without binding a
//! socket — the Go server's routes are the contract, and a route that answers the wrong
//! method is a defect a unit test can catch.
//!
//! Responses are JSON for every API path a handler owns, including 404 and 405 from a
//! handler. A route the ROUTER does not know is Go's `ServeMux` answer — plain text —
//! because that is what the oracle sends.

/// A routed request. Only the parts routing depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// Wildcard segments, in order. `/api/scans/{id}` with `/api/scans/abc` gives `["abc"]`.
    pub params: Vec<String>,
    /// Request body, empty for reads.
    pub body: Vec<u8>,
    /// Query parameters, decoded in order.
    pub query: Vec<(String, String)>,
    /// Request headers as sent, lower-cased names, duplicates preserved in order.
    /// The access guard reads `host` and `origin` from here.
    pub headers: Vec<(String, String)>,
}

impl Request {
    /// Attach a body, as the listener does.
    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }

    /// Attach the parsed request headers, as the listener does.
    pub fn with_headers(mut self, head: &str) -> Self {
        for header in head.lines() {
            if header.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                self.headers
                    .push((name.trim().to_lowercase(), value.trim().to_string()));
            }
        }
        self
    }

    pub fn new(method: &str, path: &str) -> Self {
        let (path, query) = match path.split_once('?') {
            Some((path, query)) => (path.to_string(), parse_query(query)),
            None => (path.to_string(), Vec::new()),
        };
        Self {
            method: method.to_string(),
            path,
            params: Vec::new(),
            body: Vec::new(),
            query,
            headers: Vec::new(),
        }
    }

    /// The first value of a request header, case-insensitive by name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// A response, before it is written to the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// A page, not an API answer. Only the shell is HTML; everything under `/api` is
    /// JSON, including errors, so a client never has to sniff.
    pub fn html(status: u16, body: &str) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        }
    }

    /// Go's `http.Error` shape: plain text, because the router — not a handler — is
    /// answering. An API that invents a JSON envelope here answers a different contract.
    pub fn text(status: u16, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    /// Stop the browser reusing a cached asset after a rebuild.
    pub fn no_store(mut self) -> Self {
        self.headers.push(("cache-control", "no-store".to_string()));
        self
    }

    pub fn with_header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_string()));
        self
    }
}

/// Match a path against a table, returning the route, its parameters and its methods.
///
/// **Exact entries are tried before wildcards**, whatever their order in the table.
/// A literal path is a stronger statement than a pattern, and a table where adding
/// `/api/scans/{id}` silently shadows `/api/scans/health` would be a trap.
pub fn match_route<'a>(
    routes: &'a [(&'a str, &'a [&'a str])],
    path: &str,
) -> Option<(&'a str, Vec<String>, &'a [&'a str])> {
    for (route, methods) in routes {
        if !route.contains("{}") && *route == path {
            return Some((route, Vec::new(), methods));
        }
    }

    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    for (route, methods) in routes {
        if !route.contains("{}") {
            continue;
        }
        let pattern: Vec<&str> = route.trim_matches('/').split('/').collect();
        if pattern.len() != segments.len() {
            continue;
        }
        let mut params = Vec::new();
        let mut matched = true;
        for (want, got) in pattern.iter().zip(segments.iter()) {
            if *want == "{}" {
                if got.is_empty() {
                    matched = false;
                    break;
                }
                params.push((*got).to_string());
            } else if want != got {
                matched = false;
                break;
            }
        }
        if matched {
            return Some((route, params, methods));
        }
    }
    None
}

/// The route table. One entry per path; the method is checked separately so a wrong
/// method gets 405 rather than 404 — the difference tells a client the path exists.
///
/// This is the Go server's registered surface, route for route. A route that only exists
/// in Rust would be a contract nobody agreed to.
pub const ROUTES: &[(&str, &[&str])] = &[
    ("/", &["GET"]),
    ("/scan/{}", &["GET"]),
    ("/history", &["GET"]),
    ("/api/health", &["GET"]),
    ("/api/build", &["GET"]),
    ("/api/modules", &["GET"]),
    ("/api/m/netvapt/catalog", &["GET"]),
    ("/api/m/netvapt/knowledge", &["GET"]),
    ("/api/m/netvapt/knowledge/coverage", &["GET"]),
    ("/api/m/netvapt/knowledge/gaps", &["GET"]),
    ("/api/m/netvapt/knowledge/methods", &["GET"]),
    ("/api/m/netvapt/intel", &["GET"]),
    ("/api/m/netvapt/interfaces", &["GET"]),
    ("/api/m/netvapt/profiles", &["GET"]),
    ("/api/m/netvapt/local-attribution", &["GET"]),
    ("/api/m/netvapt/engagements", &["GET", "POST"]),
    (
        "/api/m/netvapt/engagements/{}/checks/queue",
        &["GET", "POST"],
    ),
    ("/api/m/netvapt/engagements/{}/checks/queue/stop", &["POST"]),
    ("/api/m/netvapt/engagements/{}/analyze", &["POST"]),
    ("/api/m/netvapt/engagements/{}/assess", &["POST"]),
    ("/api/m/netvapt/engagements/{}/authorization", &["POST"]),
    ("/api/m/netvapt/engagements/{}/scope", &["POST"]),
    ("/api/m/netvapt/engagements/{}/audit", &["GET"]),
    ("/api/m/netvapt/engagements/{}/audit.csv", &["GET"]),
    ("/api/m/netvapt/engagements/{}/hypotheses/{}", &["POST"]),
    ("/api/m/netvapt/engagements/{}/hypotheses/{}/run", &["POST"]),
    (
        "/api/m/netvapt/engagements/{}/findings/{}/retest",
        &["POST"],
    ),
    (
        "/api/m/netvapt/engagements/{}/findings/{}/status",
        &["POST"],
    ),
    ("/api/m/netvapt/engagements/{}/report", &["GET"]),
    ("/api/m/netvapt/engagements/{}/summary", &["GET"]),
    ("/api/m/netvapt/engagements/{}/summary.csv", &["GET"]),
    ("/api/m/netvapt/engagements/{}", &["GET"]),
    ("/api/m/netvapt/runs", &["GET", "POST"]),
    ("/api/m/netvapt/runs/{}/exclude", &["POST"]),
    ("/api/m/netvapt/runs/{}/stop", &["POST"]),
    ("/api/m/netvapt/runs/{}", &["GET", "DELETE"]),
    ("/api/tools", &["GET"]),
    ("/api/policy/proposal", &["GET"]),
    ("/api/policy/approve", &["POST"]),
    ("/api/scans", &["GET", "POST"]),
    ("/api/scans/delete", &["POST"]),
    ("/api/scans/{}", &["GET", "DELETE"]),
    ("/api/scans/{}/urls", &["GET"]),
    ("/api/scans/{}/params", &["GET"]),
    ("/api/scans/{}/secrets", &["GET"]),
    ("/api/scans/{}/hosts", &["GET"]),
    ("/api/scans/{}/names", &["GET"]),
    ("/api/scans/{}/nuclei", &["GET"]),
    ("/api/scans/{}/authdiff", &["GET"]),
    ("/api/scans/{}/tls", &["GET"]),
    ("/api/scans/{}/fingerprint", &["GET"]),
    ("/api/scans/{}/exclude", &["POST", "DELETE"]),
    ("/api/scans/{}/export", &["GET"]),
    ("/api/scans/{}/report", &["GET"]),
    ("/api/scans/{}/render", &["POST"]),
    ("/api/scans/{}/diff", &["GET"]),
    ("/api/scans/{}/scope", &["POST"]),
    ("/api/scans/{}/exclude-urls", &["POST", "DELETE"]),
    ("/api/scans/{}/schedule", &["PATCH"]),
    ("/api/scans/{}/cancel", &["POST"]),
    ("/api/scans/{}/stop", &["POST"]),
    ("/api/scans/{}/resume", &["POST"]),
    ("/api/scans/{}/rescan", &["POST"]),
    ("/api/scans/{}/replay", &["POST"]),
    ("/api/scans/{}/crawl", &["POST", "DELETE"]),
    ("/api/scans/{}/findings", &["GET"]),
    ("/api/scans/{}/evidence", &["GET"]),
    ("/api/scans/{}/evidence/collect", &["POST"]),
    ("/api/scans/{}/evidence/verify", &["POST"]),
    ("/api/scans/{}/module-exports", &["GET"]),
    ("/api/scans/{}/source-names", &["GET"]),
    ("/api/scans/{}/verify-secrets", &["POST"]),
    ("/api/scans/{}/judge-secrets", &["POST"]),
    ("/api/vdp", &["GET"]),
    ("/api/vdp/{}", &["GET"]),
    ("/api/agent/model", &["GET", "POST"]),
    ("/api/agent/state", &["GET"]),
    ("/api/agent/heartbeat", &["POST"]),
    ("/api/agent/events", &["GET", "POST", "DELETE"]),
    ("/api/agent/chat", &["POST"]),
    ("/api/agent/policy", &["GET", "POST"]),
    ("/api/agent/arm", &["POST"]),
];

/// Route a request without a store. The stateful entry point is `App::handle`; this is
/// the shape the routing tests use.
pub fn handle(request: &Request) -> Response {
    App::new(None).handle(request)
}

/// The security headers every response carries. The SPA loads no inline scripts,
/// so `script-src 'self'` costs nothing; `frame-ancestors 'none'` closes
/// clickjacking; fonts and styles are self-hosted. `style-src` keeps the inline
/// style attributes the shell ships with.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
];

/// The access guard, ported from Go's `withLocalAccess` (`cmd/serve/middleware.go`):
/// a `Host` that is not loopback is rejected (DNS rebinding), an `Origin` that is
/// present must be same-origin and loopback (CSRF), and `OPTIONS` is refused
/// (cross-origin preflight). Returns the 403 response when the request is refused.
pub fn access_guard(headers: &[(String, String)]) -> Option<Response> {
    let host = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str())
        .unwrap_or("127.0.0.1");
    if !is_loopback_host(host) {
        return Some(Response::text(403, "local access only\n"));
    }
    let origin = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
        .map(|(_, value)| value.as_str())
        .unwrap_or("");
    if !origin.is_empty() {
        let refused = match url::Url::parse(origin) {
            Ok(parsed) => {
                parsed.username() != ""
                    || parsed.host_str().map(str::is_empty).unwrap_or(true)
                    || parsed.scheme() != "http"
                    || !origin_host_matches(&parsed, host)
                    || !parsed.host_str().map(is_loopback_host).unwrap_or(false)
            }
            Err(_) => true,
        };
        if refused {
            return Some(Response::text(403, "same-origin requests only\n"));
        }
    }
    None
}

/// Same-origin as Go reads it: the Origin's host-and-port equals the request's
/// `Host` header, case-insensitively.
fn origin_host_matches(origin: &url::Url, host_header: &str) -> bool {
    let origin_host = match origin.port() {
        Some(port) => format!("{}:{port}", origin.host_str().unwrap_or_default()),
        None => origin.host_str().unwrap_or_default().to_string(),
    };
    origin_host.eq_ignore_ascii_case(host_header.trim())
}

/// Whether a Host/authority names loopback: `localhost`, a loopback IP after
/// stripping the port and any IPv6 zone — the port of `isLoopbackName`.
pub fn is_loopback_host(host_port: &str) -> bool {
    let mut host = host_port.trim().to_lowercase();
    // Strip the port when the tail after the last colon is numeric and the head
    // is not a bare IPv6 literal (a bracketed IPv6 keeps its colons until here).
    if let Some((head, tail)) = host.rsplit_once(':') {
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) && head.contains('.') {
            host = head.to_string();
        }
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.trim().trim_end_matches('.').to_string();
    let host = match host.split_once('%') {
        Some((host, _zone)) => host.to_string(),
        None => host,
    };
    if host == "localhost" {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Serialise a response: status line, headers, body.
pub fn to_bytes(response: &Response) -> Vec<u8> {
    to_bytes_for(response, false)
}

/// Serialise a response, optionally dropping the body for a HEAD request.
///
/// Go's mux runs the GET handler and writes the headers with the body
/// suppressed, so a HEAD still carries an honest `Content-Length`. The header
/// names are canonicalised the way Go's `net/http` writes them — a client that
/// dict-looks up `Cache-Control` must not depend on this server's spelling.
pub fn to_bytes_for(response: &Response, head_only: bool) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{}: {value}\r\n", canonical_header_name(name)));
    }
    for (name, value) in SECURITY_HEADERS {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");

    let mut out = head.into_bytes();
    if !head_only {
        out.extend_from_slice(&response.body);
    }
    out
}

/// The canonical MIME header key, as Go's `textproto.CanonicalMIMEHeaderKey`
/// builds it: the first letter of the key and of every dash-separated part is
/// upper case, the rest lower.
pub fn canonical_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for character in name.chars() {
        if character == '-' {
            upper = true;
            out.push('-');
        } else if upper {
            out.extend(character.to_uppercase());
            upper = false;
        } else {
            out.extend(character.to_lowercase());
        }
    }
    out
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        // An unlisted status is a programming error, not a client-facing condition; the
        // code is still on the wire, and the tests pin the statuses this server emits.
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_yields_its_parameter() {
        let routes: &[(&str, &[&str])] = &[("/api/scans/{}", &["GET"])];
        let (route, params, _) = match_route(routes, "/api/scans/abc123").expect("match");
        assert_eq!(route, "/api/scans/{}");
        assert_eq!(params, vec!["abc123"]);
    }

    #[test]
    fn an_exact_path_beats_a_wildcard() {
        let routes: &[(&str, &[&str])] =
            &[("/api/scans/{}", &["GET"]), ("/api/scans/health", &["GET"])];
        let (route, params, _) = match_route(routes, "/api/scans/health").expect("match");
        assert_eq!(route, "/api/scans/health", "the literal wins");
        assert!(params.is_empty());
    }

    #[test]
    fn a_wildcard_does_not_swallow_extra_segments() {
        let routes: &[(&str, &[&str])] = &[("/api/scans/{}", &["GET"])];
        assert!(match_route(routes, "/api/scans/a/b").is_none());
        assert!(
            match_route(routes, "/api/scans/").is_none(),
            "an empty id is not an id"
        );
    }

    #[test]
    fn the_index_serves_html_and_the_api_stays_json() {
        let page = handle(&Request::new("GET", "/"));
        assert_eq!(page.status, 200);
        assert_eq!(page.content_type, "text/html; charset=utf-8");
        assert!(String::from_utf8_lossy(&page.body).contains("jsscan"));

        let api = handle(&Request::new("GET", "/api/health"));
        assert_eq!(
            api.content_type, "application/json",
            "no sniffing under /api"
        );
    }

    #[test]
    fn health_is_exactly_the_go_answer() {
        let response = handle(&Request::new("GET", "/api/health"));
        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "application/json");

        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(
            body,
            serde_json::json!({ "status": "ok" }),
            "Go sends no version key, so neither does this"
        );
    }

    #[test]
    fn a_query_string_is_not_part_of_the_route() {
        let response = handle(&Request::new("GET", "/api/health?x=1"));
        assert_eq!(response.status, 200);
    }

    #[test]
    fn an_unknown_path_is_the_routers_text_404() {
        let response = handle(&Request::new("GET", "/api/nope"));
        assert_eq!(response.status, 404);
        assert_eq!(
            response.content_type, "text/plain; charset=utf-8",
            "Go's mux answers text here; a JSON envelope would be a different contract"
        );
        assert_eq!(response.body, b"404 page not found\n");
    }

    #[test]
    fn a_known_path_with_the_wrong_method_is_405_not_404() {
        let response = handle(&Request::new("POST", "/api/health"));
        assert_eq!(response.status, 405, "the path exists; the method does not");
        assert_eq!(
            response.headers,
            vec![("allow", "GET".to_string())],
            "a 405 says what is allowed"
        );
    }

    #[test]
    fn the_wire_form_carries_a_length_and_closes() {
        let bytes = to_bytes(&handle(&Request::new("GET", "/api/health")));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("content-type: application/json"), "{text}");
        assert!(text.contains("connection: close"), "{text}");
    }
}

pub mod agent;
pub mod agent_loop;
pub mod agent_models;
pub mod app;
pub mod diff;
pub mod evidence_collect;
pub mod evidence_verify;
pub mod export;
pub mod knowledge;
pub mod modules;
pub mod netvapt_module;
pub mod pi_supervisor;
pub mod render;
pub mod replay;
pub mod report;
pub mod scope_import;
pub mod serve;
pub mod stream;
pub mod tools;
pub mod ui;
pub mod vapt_approaches;
pub mod vapt_assistant;
pub mod vapt_catalog;
pub mod vapt_intel;
pub mod vapt_queue;
pub mod vapt_scope;
pub use app::App;
pub use serve::Server;
pub use stream::StreamPlan;

/// The one JSON 404 body every scan-scoped handler uses.
pub(crate) fn scan_not_found() -> Response {
    Response::json(404, serde_json::json!({ "error": "scan not found" }))
}

/// Decode a query string into key/value pairs, percent-decoding the values.
fn parse_query(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        out.push((percent_decode(key), percent_decode(value)));
    }
    out
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
