//! The headers a target-facing request carries.
//!
//! Ported from `internal/signals/browser.go` (`BrowserTransport`). Building the header
//! set as data keeps it reviewable: the client that lands later applies this map, and a
//! test can assert what a target will actually see without running a request.
//!
//! Two rules, both copied rather than derived:
//!
//! - **Only absent headers are filled.** A caller that set its own `Accept` or
//!   `User-Agent` keeps it; the transport fills the gaps a browser would have filled.
//! - **`Accept` follows the path, not the stage.** A `.js` fetch, an `/api/` call and a
//!   document load each ask for something different, because that is what a browser
//!   would send — a scan that asks for JSON on a script looks like a scanner.

use jsscan_net::client::{request_shape, ClientProfile};

/// The `Accept` a browser would send for this path.
pub fn accept_for_path(path: &str) -> &'static str {
    let lower = path.to_lowercase();

    let is_asset = lower.contains("/_next/static")
        || lower.contains("/assets/")
        || lower.contains("/static/")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs");

    if is_asset {
        return "*/*";
    }
    if lower.ends_with(".json")
        || lower.contains("/api/")
        || lower.ends_with("/api")
        || lower.contains("/graphql")
    {
        return "application/json, text/plain, */*";
    }
    if lower.ends_with(".css") {
        return "text/css,*/*;q=0.1";
    }
    if [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif",
    ]
    .iter()
    .any(|extension| lower.ends_with(extension))
    {
        return "image/avif,image/webp,image/apng,image/*,*/*;q=0.8";
    }
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
}

/// The `Sec-Fetch-*` triple for a request kind.
pub fn fetch_metadata(is_document: bool) -> [(&'static str, &'static str); 3] {
    if is_document {
        [
            ("sec-fetch-site", "none"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ]
    } else {
        [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ]
    }
}

/// Build the headers for one request.
///
/// Returns them in a fixed order so the output is comparable in a test and stable in a
/// capture. `user_agent` comes from the caller because the per-host selection lives in
/// the pool, and a client that picks its own would defeat the determinism.
pub fn build_headers(
    profile: &ClientProfile,
    url: &str,
    user_agent: &str,
) -> Vec<(&'static str, String)> {
    let path = url::Url::parse(url)
        .map(|parsed| parsed.path().to_string())
        .unwrap_or_else(|_| url.to_string());
    let shape = request_shape(profile);
    let is_document = accept_for_path(&path).starts_with("text/html");

    let mut headers: Vec<(&'static str, String)> = Vec::with_capacity(8);
    headers.push(("user-agent", user_agent.to_string()));
    headers.push(("accept", accept_for_path(&path).to_string()));

    for (name, value) in fetch_metadata(is_document) {
        headers.push((name, value.to_string()));
    }
    headers.push(("accept-language", shape.accept_language.to_string()));

    if let Some(connection) = shape.connection {
        headers.push(("connection", connection.to_string()));
    }
    if is_document {
        headers.push(("upgrade-insecure-requests", "1".to_string()));
        headers.push(("sec-fetch-user", "?1".to_string()));
    }
    // `Accept-Encoding` is absent by construction: the profile disables compression and
    // a compressed body would change the bytes the body hash is taken over.
    headers
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_net::client::{profile, Stage};

    #[test]
    fn accept_follows_the_path_not_the_stage() {
        assert_eq!(accept_for_path("/app.js"), "*/*");
        assert_eq!(accept_for_path("/_next/static/chunk.js"), "*/*");
        assert_eq!(
            accept_for_path("/api/users"),
            "application/json, text/plain, */*"
        );
        assert_eq!(
            accept_for_path("/data.json"),
            "application/json, text/plain, */*"
        );
        assert_eq!(
            accept_for_path("/graphql"),
            "application/json, text/plain, */*"
        );
        assert_eq!(accept_for_path("/style.css"), "text/css,*/*;q=0.1");
        assert!(accept_for_path("/logo.png").starts_with("image/avif"));
        assert!(accept_for_path("/index.html").starts_with("text/html"));
    }

    #[test]
    fn a_document_request_carries_the_navigation_metadata() {
        let headers = build_headers(&profile(Stage::Crawl, 20), "https://a.test/page", "ua/1");
        let find = |name: &str| {
            headers
                .iter()
                .find(|(header, _)| *header == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(find("sec-fetch-mode"), Some("navigate"));
        assert_eq!(find("sec-fetch-dest"), Some("document"));
        assert_eq!(find("sec-fetch-user"), Some("?1"));
        assert_eq!(find("upgrade-insecure-requests"), Some("1"));
    }

    #[test]
    fn a_subresource_request_does_not_look_like_navigation() {
        let headers = build_headers(&profile(Stage::Crawl, 20), "https://a.test/app.js", "ua/1");
        let find = |name: &str| {
            headers
                .iter()
                .find(|(header, _)| *header == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(find("sec-fetch-mode"), Some("cors"));
        assert_eq!(find("sec-fetch-dest"), Some("empty"));
        assert_eq!(find("sec-fetch-user"), None);
    }

    #[test]
    fn no_request_ever_asks_for_compression() {
        for url in [
            "https://a.test/",
            "https://a.test/app.js",
            "https://a.test/api/x",
        ] {
            let headers = build_headers(&profile(Stage::Crawl, 20), url, "ua/1");
            assert!(
                !headers.iter().any(|(name, _)| *name == "accept-encoding"),
                "{url} must not negotiate compression"
            );
        }
    }

    #[test]
    fn a_target_stage_closes_the_connection_and_the_archive_stage_does_not() {
        let crawl = build_headers(&profile(Stage::Crawl, 20), "https://a.test/", "ua/1");
        assert!(crawl
            .iter()
            .any(|(name, value)| *name == "connection" && value == "close"));

        let archive = build_headers(&profile(Stage::Evidence, 20), "https://a.test/", "ua/1");
        assert!(!archive.iter().any(|(name, _)| *name == "connection"));
    }

    #[test]
    fn the_caller_supplied_user_agent_is_used_verbatim() {
        let headers = build_headers(
            &profile(Stage::Crawl, 20),
            "https://a.test/",
            "Mozilla/5.0 x",
        );
        assert_eq!(headers[0], ("user-agent", "Mozilla/5.0 x".to_string()));
    }
}
