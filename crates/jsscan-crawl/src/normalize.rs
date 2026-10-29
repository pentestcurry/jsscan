//! URL normalisation, content classification and crawl priority.
//!
//! Ported from `internal/crawl/normalize.go`. These are the crawl's pure predicates,
//! written before the engine because everything the engine decides — what to fetch,
//! what to skip, what to fetch first — is one of these functions' answers.
//!
//! Two rules carry the design and are easy to lose:
//!
//! - **Dedupe is scheme-blind.** `http://host/x` and `https://host/x` normalise to the
//!   same key unless a non-default port makes the scheme meaningful. A crawl that
//!   keeps both fetches the same page twice and reports two findings.
//! - **Tracking parameters are stripped, keys and values alike.** `utm_*` by prefix,
//!   the ad-network ids by name, both case-insensitively.

use std::collections::HashSet;
use std::sync::OnceLock;

use url::Url;

fn junk_extensions() -> &'static HashSet<&'static str> {
    static EXT: OnceLock<HashSet<&'static str>> = OnceLock::new();
    EXT.get_or_init(|| {
        [
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".woff", ".woff2",
            ".ttf", ".eot", ".otf", ".zip", ".gz", ".tgz", ".rar", ".7z", ".tar", ".pdf", ".doc",
            ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".mp3", ".mp4", ".avi", ".mov", ".webm",
            ".mkv", ".exe", ".dmg", ".iso", ".bin",
        ]
        .into_iter()
        .collect()
    })
}

fn tracking_params() -> &'static HashSet<&'static str> {
    static PARAMS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    PARAMS.get_or_init(|| {
        [
            "fbclid", "gclid", "gclsrc", "dclid", "msclkid", "mc_cid", "mc_eid", "_ga", "_gl",
            "yclid",
        ]
        .into_iter()
        .collect()
    })
}

const LOGOUT_HINTS: [&str; 6] = [
    "/logout",
    "/signout",
    "/sign-out",
    "/log-out",
    "/sign_out",
    "/log_out",
];

/// Clean a URL for crawl dedupe. Empty means unusable and must not be queued.
pub fn normalize_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let Ok(mut url) = Url::parse(raw) else {
        return String::new();
    };
    let scheme = url.scheme().to_lowercase();
    if scheme != "http" && scheme != "https" {
        return String::new();
    }
    let Some(host) = url.host_str().map(str::to_lowercase) else {
        return String::new();
    };
    if host.is_empty() {
        return String::new();
    }

    // Prefer the https key so the same page over both schemes dedupes to one entry.
    let mut key_scheme = "https";
    let mut host_port = host.clone();
    if let Some(port) = url.port() {
        if port != 80 && port != 443 {
            host_port = format!("{host}:{port}");
            key_scheme = &scheme;
        }
    }

    if url.set_scheme(key_scheme).is_err() {
        return String::new();
    }
    if url.set_host(Some(&host_port)).is_err() {
        return String::new();
    }
    url.set_fragment(None);

    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| {
            let key = key.to_lowercase();
            !key.starts_with("utm_") && !tracking_params().contains(key.as_str())
        })
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    if kept.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(kept);
    }

    if url.path().is_empty() {
        url.set_path("/");
    }
    url.to_string()
}

/// Restore a fetchable URL for a host's preferred scheme.
pub fn display_url(normalized: &str, preferred_scheme: &str) -> String {
    let Ok(mut url) = Url::parse(normalized) else {
        return normalized.to_string();
    };
    if preferred_scheme == "http" || preferred_scheme == "https" {
        let _ = url.set_scheme(preferred_scheme);
    }
    url.to_string()
}

/// Is this path an asset or a logout link — not something to crawl?
pub fn is_junk_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    let without_query = lower.split('?').next().unwrap_or("");
    if let Some(extension) = extension_of(without_query) {
        if junk_extensions().contains(extension) {
            return true;
        }
    }
    LOGOUT_HINTS.iter().any(|hint| lower.contains(hint))
}

fn extension_of(path: &str) -> Option<&str> {
    let file = path.rsplit('/').next().unwrap_or(path);
    let dot = file.rfind('.')?;
    Some(&file[dot..])
}

/// A JavaScript body by URL shape.
pub fn is_js_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let path = url.path().to_lowercase();
    path.ends_with(".js") || path.ends_with(".mjs") || path.contains(".js?")
}

/// Is this content type textual — i.e. worth scanning for secrets? An empty type
/// counts as text, matching Go.
pub fn is_text_content(content_type: &str) -> bool {
    let content_type = content_type.trim().to_lowercase();
    if content_type.is_empty() {
        return true;
    }
    if content_type.starts_with("text/") {
        return true;
    }
    [
        "json",
        "xml",
        "javascript",
        "yaml",
        "csv",
        "x-www-form-urlencoded",
    ]
    .iter()
    .any(|needle| content_type.contains(needle))
}

/// Is a body plausibly textual, so a script served as `application/octet-stream` is
/// still scanned? Judged on the first 512 bytes; binary fails comfortably.
pub fn looks_like_text(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    let bytes = body.as_bytes();
    let sample = &bytes[..bytes.len().min(512)];
    let printable = sample
        .iter()
        .filter(|byte| {
            let byte = **byte;
            matches!(byte, b'\t' | b'\n' | b'\r') || (0x20..0x7f).contains(&byte)
        })
        .count();
    printable * 100 / sample.len() >= 85
}

/// Lower number means fetch sooner.
pub fn priority_of(raw: &str) -> u32 {
    let Ok(url) = Url::parse(raw) else {
        return 50;
    };
    let path = url.path().to_lowercase();
    let base = path.rsplit('/').next().unwrap_or("");
    if base == "robots.txt" {
        return 0;
    }
    if base == "sitemap.xml" || path.contains("sitemap") {
        return 1;
    }
    if is_js_url(raw) {
        return 2;
    }
    if path.contains("/api/") || path.starts_with("/api") {
        return 3;
    }
    if path.contains("swagger") || path.contains("openapi") || path.contains("graphql") {
        return 4;
    }
    20
}

/// Do two URLs share a host, ignoring scheme, port and path?
pub fn same_host(a: &str, b: &str) -> bool {
    let (Ok(left), Ok(right)) = (Url::parse(a), Url::parse(b)) else {
        return false;
    };
    match (left.host_str(), right.host_str()) {
        (Some(left), Some(right)) => {
            let left = left.to_lowercase();
            !left.is_empty() && left == right.to_lowercase()
        }
        _ => false,
    }
}

/// The host of a URL, lowercased, or empty when it does not parse.
pub fn host_of(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(str::to_lowercase))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_page_over_both_schemes_normalises_to_one_key() {
        assert_eq!(
            normalize_url("http://Example.com/x?utm_source=a&id=1#frag"),
            normalize_url("https://example.com/x?id=1")
        );
    }

    #[test]
    fn tracking_parameters_go_and_real_ones_stay() {
        let normalized = normalize_url("https://a.test/p?utm_campaign=x&gclid=y&id=7&q=a");
        assert!(normalized.contains("id=7"), "{normalized}");
        assert!(normalized.contains("q=a"), "{normalized}");
        assert!(!normalized.contains("utm_"), "{normalized}");
        assert!(!normalized.contains("gclid"), "{normalized}");
    }

    #[test]
    fn a_non_default_port_keeps_its_scheme() {
        let normalized = normalize_url("http://a.test:8080/x");
        assert!(normalized.starts_with("http://a.test:8080"), "{normalized}");
    }

    #[test]
    fn an_empty_path_becomes_a_slash() {
        assert_eq!(normalize_url("https://a.test"), "https://a.test/");
    }

    #[test]
    fn unusable_urls_normalise_to_empty() {
        for raw in ["", "   ", "not a url", "ftp://a.test/x", "/relative"] {
            assert_eq!(normalize_url(raw), "", "{raw}");
        }
    }

    #[test]
    fn junk_paths_are_assets_and_logouts() {
        assert!(is_junk_path("/static/logo.PNG"));
        assert!(is_junk_path("/account/logout"));
        assert!(
            !is_junk_path("/app.js?v=1.css"),
            "extension is read before the query"
        );
        assert!(!is_junk_path("/api/users"));
        assert!(!is_junk_path("/app.js"));
    }

    #[test]
    fn javascript_is_recognised_by_shape() {
        assert!(is_js_url("https://a.test/app.js"));
        assert!(is_js_url("https://a.test/app.mjs"));
        assert!(!is_js_url("https://a.test/app.css"));
        assert!(!is_js_url("not a url"));
    }

    #[test]
    fn textual_content_is_recognised_and_binary_is_not() {
        assert!(is_text_content(""));
        assert!(is_text_content("text/html; charset=utf-8"));
        assert!(is_text_content("application/json"));
        assert!(is_text_content("application/x-javascript"));
        assert!(!is_text_content("image/png"));
        assert!(!is_text_content("application/octet-stream"));
    }

    #[test]
    fn a_binary_body_is_not_text_but_a_script_served_as_octets_is() {
        assert!(looks_like_text("var a = 1;\nconsole.log(a);"));
        assert!(!looks_like_text("\u{0}\u{1}\u{2}\u{3}"));
        assert!(!looks_like_text(""));
    }

    #[test]
    fn priority_orders_robots_then_sitemaps_then_scripts_then_api() {
        assert_eq!(priority_of("https://a.test/robots.txt"), 0);
        assert_eq!(priority_of("https://a.test/sitemap.xml"), 1);
        assert_eq!(priority_of("https://a.test/app.js"), 2);
        assert_eq!(priority_of("https://a.test/api/users"), 3);
        assert_eq!(priority_of("https://a.test/swagger.json"), 4);
        assert_eq!(priority_of("https://a.test/about"), 20);
    }

    #[test]
    fn host_helpers_ignore_scheme_and_port() {
        assert!(same_host("http://A.test:8080/x", "https://a.test/y"));
        assert!(!same_host("https://a.test/x", "https://b.test/y"));
        assert_eq!(host_of("https://A.Test/x"), "a.test");
        assert_eq!(host_of("garbage"), "");
    }
}
