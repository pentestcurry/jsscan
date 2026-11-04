//! The replay: the scan's verified routes and replayable parameter rows, sent
//! through a loopback proxy the operator runs.
//!
//! Ported from `handleReplay` in `cmd/serve/handlers_exports.go`. The contract is
//! constant — verified routes plus request-skeleton params; the `only_verified`
//! flag is accepted and ignored so older clients keep working. A targeted replay
//! (URLs or skeletons in the body) sends only the matching rows; empty lists keep
//! the whole-scan behaviour. At most 200 requests, and the answer says why rows
//! were skipped — a bare "sent: 0" is the silence this project has decided against.

use std::net::ToSocketAddrs;

use serde_json::{json, Value};

use jsscan_auth::AuthConfig;
use jsscan_crawl::proxy::send_through_proxy;

/// The proxy must be loopback: a replay rides an intercepting proxy the operator
/// controls on this machine, and a proxy address that resolves anywhere else would
/// send the scan's own requests — credentials included — to a host nobody approved.
/// The resolved socket address is returned rather than the name: a name re-resolved
/// at dial time is a TOCTOU that ships the credentials to whoever answers DNS then.
fn validate_loopback(proxy_url: &str) -> Result<(std::net::SocketAddr, u16), String> {
    let parsed = url::Url::parse(proxy_url).map_err(|error| format!("proxy URL parse: {error}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("proxy scheme must be http(s)".to_string());
    }
    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| "proxy host required".to_string())?
        .to_string();
    let port = parsed.port().unwrap_or_else(|| match parsed.scheme() {
        "https" => 443,
        _ => 80,
    });
    let addresses: Vec<std::net::SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| format!("proxy host {host:?} does not resolve"))?
        .collect();
    if addresses.is_empty() {
        return Err(format!("proxy host {host:?} does not resolve"));
    }
    for address in &addresses {
        if !address.ip().is_loopback() {
            return Err(format!(
                "proxy host {host:?} resolves to {} — only loopback proxies are accepted",
                address.ip()
            ));
        }
    }
    Ok((addresses[0], port))
}

/// One request the replay will send.
struct Target {
    method: String,
    url: String,
    body: String,
}

/// The schema-type stub a body shape renders to, Go's `shapeBodyPlaceholder`:
/// graphql rows have a fixed shape, everything else keeps its key tree with
/// empty-string placeholders.
fn shape_body_placeholder(shape: &str, param_type: &str) -> String {
    if param_type == "graphql" {
        return r#"{"query":"","variables":{}}"#.to_string();
    }
    let mut props = serde_json::Map::new();
    parse_shape(shape, &mut props);
    let stub = shape_stub_object(&Value::Object(props));
    serde_json::to_string(&stub).unwrap_or_else(|_| "{}".to_string())
}

/// Go's `parseShape`: the compact key tree extraction stores, parsed by hand —
/// a nested `{...}` value is an object, anything else is a string field.
fn parse_shape(shape: &str, props: &mut serde_json::Map<String, Value>) -> bool {
    let s = shape.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return false;
    }
    let body = &s[1..s.len() - 1];
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] != b':' && bytes[i] != b',' && bytes[i] != b'{' {
            i += 1;
        }
        let key = body[start..i].trim().to_string();
        if key.is_empty() {
            i += 1;
            continue;
        }
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'{' {
            let mut depth = 0i32;
            let sub_start = i;
            while i < bytes.len() {
                match bytes[i] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                i += 1;
                if depth == 0 {
                    break;
                }
            }
            let mut sub = serde_json::Map::new();
            parse_shape(&body[sub_start..i], &mut sub);
            props.insert(
                key,
                json!({ "type": "object", "properties": Value::Object(sub) }),
            );
        } else {
            props.insert(key, json!({ "type": "string" }));
        }
        while i < bytes.len() && bytes[i] != b',' {
            i += 1;
        }
        i += 1;
    }
    true
}

/// Swap the schema-type stubs for empty strings, recursing through nested
/// objects so key trees keep their structure.
fn shape_stub_object(props: &Value) -> Value {
    let Some(map) = props.as_object() else {
        return json!("");
    };
    let mut out = serde_json::Map::new();
    for (key, value) in map {
        if let Some(nested) = value.get("properties").and_then(Value::as_object) {
            out.insert(
                key.clone(),
                shape_stub_object(&Value::Object(nested.clone())),
            );
        } else {
            out.insert(key.clone(), json!(""));
        }
    }
    Value::Object(out)
}

/// The reason rows were skipped, in words a reader can act on.
fn skip_reason(no_context: usize, no_endpoint: usize) -> String {
    match (no_context, no_endpoint) {
        (0, 0) => String::new(),
        (_, 0) => format!(
            "{no_context} parameter row(s) have no request context, so there is no endpoint to send"
        ),
        (0, _) => format!(
            "{no_endpoint} parameter row(s) name no endpoint, so there is no URL to send"
        ),
        (no_context, no_endpoint) => format!(
            "{no_context} parameter row(s) have no request context and {no_endpoint} name no endpoint, so there is nothing to send"
        ),
    }
}

/// Run the replay and produce the response body.
pub fn run(store: &jsscan_store::Store, scan_id: &str, body: &Value) -> Response2 {
    let proxy_url = body
        .get("proxy_url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if proxy_url.is_empty() {
        return Response2::bad_request("proxy_url is required");
    }
    // `only_verified` is accepted and ignored, exactly as Go decodes it.
    let want_urls: Vec<String> = string_list(body.get("urls"));
    let want_skeletons: Vec<String> = string_list(body.get("skeletons"));

    let (proxy_socket, _proxy_port) = match validate_loopback(&proxy_url) {
        Ok(pair) => pair,
        Err(error) => return Response2::bad_request(&error),
    };

    let Some(scan) = (match jsscan_store::read_scan::get_scan_full_json(store, scan_id) {
        Ok(scan) => scan,
        Err(error) => return Response2::internal(error.to_string()),
    }) else {
        return Response2::not_found();
    };

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut targets: Vec<Target> = Vec::with_capacity(128);
    let add = |method: &str,
               raw: &str,
               body_json: &str,
               targets: &mut Vec<Target>,
               seen: &mut std::collections::HashSet<String>| {
        let raw = raw.trim();
        if !raw.starts_with("http") {
            return;
        }
        let mut method = method.trim().to_uppercase();
        if method.is_empty() {
            method = "GET".to_string();
        }
        if !body_json.is_empty() && method == "GET" {
            method = "POST".to_string();
        }
        let key = format!("{method}\u{0}{raw}");
        if !seen.insert(key) {
            return;
        }
        targets.push(Target {
            method,
            url: raw.to_string(),
            body: body_json.to_string(),
        });
    };

    // Verified routes: in scope, confirmed by the verifier, with the verb on record.
    let targeted = !want_urls.is_empty() || !want_skeletons.is_empty();
    for route in crate::export::verified_routes(&scan) {
        let url = route.get("url").and_then(Value::as_str).unwrap_or_default();
        let method = route
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if targeted && !want_urls.iter().any(|want| want == url) {
            continue;
        }
        add(method, url, "", &mut targets, &mut seen);
    }

    // Parameter rows: the skeleton exists exactly when the row carries a replayable
    // request context. A graphql row whose extraction could not know the endpoint
    // displays its source URL as the target, so that is what the replay sends.
    let params = jsscan_store::read_scan::load_params(store, scan_id).unwrap_or_default();
    let mut skipped_no_context = 0usize;
    let mut skipped_no_endpoint = 0usize;
    for row in &params {
        if targeted {
            let by_url = want_urls.iter().any(|want| want == &row.endpoint);
            let by_skeleton = want_skeletons.iter().any(|want| want == &row.skeleton);
            if !by_url && !by_skeleton {
                continue;
            }
        }
        if row.skeleton.is_empty() {
            skipped_no_context += 1;
            continue;
        }
        let mut raw = row.endpoint.clone();
        if raw.is_empty() {
            if row.param_type == "graphql"
                && (row.source_url.starts_with("http://") || row.source_url.starts_with("https://"))
            {
                raw = row.source_url.clone();
            } else {
                skipped_no_endpoint += 1;
                continue;
            }
        }
        if !raw.starts_with("http") {
            raw = format!("https://{}{}", row.host, raw);
        }
        let body_json = if row.param_type == "body_json" || row.param_type == "graphql" {
            shape_body_placeholder(&row.body_shape, &row.param_type)
        } else {
            String::new()
        };
        add(&row.http_method, &raw, &body_json, &mut targets, &mut seen);
    }

    const MAX_REPLAY: usize = 200;
    let capped = targets.len() > MAX_REPLAY;
    targets.truncate(MAX_REPLAY);

    // The scan's own credentials ride along: the replay compares what the target
    // answers the operator's session with, which is the point of the pass.
    let auth: Option<AuthConfig> = scan
        .get("options")
        .and_then(|options| options.get("auth_config"))
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok());
    let mut auth_headers: Vec<(String, String)> = Vec::new();
    if let Some(config) = &auth {
        for (name, value) in &config.headers {
            auth_headers.push((name.clone(), value.clone()));
        }
        let cookie = config.cookie_header();
        if !cookie.is_empty() {
            auth_headers.push(("cookie".to_string(), cookie));
        }
        if !config.bearer_token.is_empty() {
            auth_headers.push((
                "authorization".to_string(),
                format!("Bearer {}", config.bearer_token),
            ));
        }
    }
    let auth_headers: Vec<(&str, String)> = auth_headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.clone()))
        .collect();

    let mut sent = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for target in &targets {
        let outcome = send_through_proxy(
            proxy_socket,
            &target.method,
            &target.url,
            &target.body,
            &auth_headers,
        );
        match outcome {
            Ok(_) => sent += 1,
            Err(error) => errors.push(error),
        }
    }

    Response2::ok(json!({
        "sent": sent,
        "errors": errors,
        "skipped": skipped_no_context + skipped_no_endpoint,
        "skipped_reason": skip_reason(skipped_no_context, skipped_no_endpoint),
        "capped": capped,
    }))
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The handler's outcome, so `run` stays free of the App's types.
pub struct Response2 {
    pub status: u16,
    pub body: Value,
}

impl Response2 {
    fn ok(body: Value) -> Self {
        Self { status: 200, body }
    }
    fn bad_request(message: &str) -> Self {
        Self {
            status: 400,
            body: json!({ "error": message }),
        }
    }
    fn not_found() -> Self {
        Self {
            status: 404,
            body: json!({ "error": "scan not found" }),
        }
    }
    fn internal(message: String) -> Self {
        Self {
            status: 500,
            body: json!({ "error": message }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proxy_must_be_loopback_and_must_resolve() {
        assert!(validate_loopback("http://127.0.0.1:9999").is_ok());
        assert!(validate_loopback("http://localhost:8080").is_ok());
        let refused = validate_loopback("http://example.com:8080");
        assert!(
            refused.err().unwrap_or_default().contains("loopback"),
            "a non-loopback proxy is refused by name"
        );
        assert!(validate_loopback("ftp://127.0.0.1:9999").is_err());
        assert!(validate_loopback("").is_err());
    }

    #[test]
    fn shapes_render_their_key_tree_with_empty_placeholders() {
        // The real stored shapes are bare key trees: `{credentials,method,headers}`.
        let rendered = shape_body_placeholder("{credentials,method,headers}", "body_json");
        let value: Value = serde_json::from_str(&rendered).expect("json");
        assert_eq!(value["credentials"], "");
        assert_eq!(value["method"], "");
        assert_eq!(value["headers"], "");

        // A graphql row has a fixed shape whatever its stored body said.
        assert_eq!(
            shape_body_placeholder("", "graphql"),
            r#"{"query":"","variables":{}}"#
        );

        // A quoted-key tree keeps its quotes, exactly as Go marshals the same map.
        let nested = shape_body_placeholder(
            r#"{"query":"GetUser","variables":{id,filters}}"#,
            "body_json",
        );
        let value: Value = serde_json::from_str(&nested).expect("json");
        assert_eq!(value["\"query\""], "", "the quoted key stays quoted");
        assert_eq!(value["\"variables\""]["id"], "");
        assert_eq!(value["\"variables\""]["filters"], "");
    }

    #[test]
    fn a_broken_shape_renders_an_empty_object_not_a_panic() {
        assert_eq!(shape_body_placeholder("not a shape", "body_json"), "{}");
    }

    #[test]
    fn the_skip_reason_names_both_holes() {
        assert_eq!(skip_reason(0, 0), "");
        assert_eq!(
            skip_reason(3, 0),
            "3 parameter row(s) have no request context, so there is no endpoint to send"
        );
        assert_eq!(
            skip_reason(0, 2),
            "2 parameter row(s) name no endpoint, so there is no URL to send"
        );
        assert!(skip_reason(1, 2).contains("and 2 name no endpoint"));
    }
}
