//! The dashboard server: routing and responses.
//!
//! The router is a pure function so the routing table can be tested without binding a
//! socket — the Go server's 65 routes are the contract, and a route that answers the
//! wrong method is a defect a unit test can catch.
//!
//! Responses are JSON for every API path, including 404 and 405. An HTML error page
//! from an API is how a dashboard ends up rendering `[object Object]`.

use serde_json::json;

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
}

impl Request {
    /// Attach a body, as the listener does.
    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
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
        }
    }
}

/// A response, before it is written to the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    /// A page, not an API answer. Only `/` serves HTML; everything under `/api` is
    /// JSON, including errors, so a client never has to sniff.
    pub fn html(status: u16, body: &str) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body: body.as_bytes().to_vec(),
        }
    }

    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.to_string().into_bytes(),
        }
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
pub const ROUTES: &[(&str, &[&str])] = &[
    ("/", &["GET"]),
    ("/api/health", &["GET"]),
    ("/api/version", &["GET"]),
];

/// Route a request.
pub fn handle(request: &Request) -> Response {
    let method = request.method.to_uppercase();
    let path = request.path.as_str();

    match ROUTES.iter().find(|(route, _)| *route == path) {
        Some((route, methods)) => {
            if !methods.iter().any(|allowed| *allowed == method) {
                return Response::json(
                    405,
                    json!({ "error": "method not allowed", "path": route }),
                );
            }
            dispatch(path)
        }
        None => Response::json(404, json!({ "error": "not found", "path": path })),
    }
}

fn dispatch(path: &str) -> Response {
    match path {
        "/" => Response::html(
            200,
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>jsscan</title></head>
<body><h1>jsscan</h1><p>Rust server. The dashboard is not ported yet.</p>
<p>API: <a href="/api/health">/api/health</a>, <a href="/api/scans">/api/scans</a></p>
</body></html>"#,
        ),
        "/api/version" => Response::json(200, json!({ "version": env!("CARGO_PKG_VERSION") })),
        "/api/health" => Response::json(
            200,
            json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }),
        ),
        _ => Response::json(404, json!({ "error": "not found", "path": path })),
    }
}

/// Serialise a response: status line, minimal headers, body.
pub fn to_bytes(response: &Response) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&response.body);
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
        assert!(String::from_utf8_lossy(&page.body).contains("<h1>jsscan</h1>"));

        let api = handle(&Request::new("GET", "/api/health"));
        assert_eq!(
            api.content_type, "application/json",
            "no sniffing under /api"
        );
    }

    #[test]
    fn health_says_ok_with_a_version() {
        let response = handle(&Request::new("GET", "/api/health"));
        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "application/json");

        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["status"], "ok");
        assert!(body["version"].is_string());
    }

    #[test]
    fn a_query_string_is_not_part_of_the_route() {
        let response = handle(&Request::new("GET", "/api/health?x=1"));
        assert_eq!(response.status, 200);
    }

    #[test]
    fn an_unknown_path_is_json_404() {
        let response = handle(&Request::new("GET", "/api/nope"));
        assert_eq!(response.status, 404);
        assert_eq!(response.content_type, "application/json");
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["error"], "not found");
    }

    #[test]
    fn a_known_path_with_the_wrong_method_is_405_not_404() {
        let response = handle(&Request::new("POST", "/api/health"));
        assert_eq!(response.status, 405, "the path exists; the method does not");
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

pub mod app;
pub mod serve;
pub use app::App;
pub use serve::Server;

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
