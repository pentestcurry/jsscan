//! Cross-host scripts that discovery records but never fetches.
//!
//! Ported from the candidate half of Go's `runExternalScriptPass`. Discovery
//! drops an off-host `<script src>` because a page-controlled URL must not be
//! able to send the crawler to a host of the page's choosing. With the option
//! on, the caller fetches a bounded, allow-list-filtered set after the crawl has
//! drained, so the pass can never take a queue slot from discovery.

use std::collections::HashSet;

use url::Url;

use crate::fetch::Fetched;
use crate::html::extract_html;
use crate::normalize::{normalize_url, same_host};

/// How many third-party scripts one pass may analyse.
pub const MAX_EXTERNAL_SCRIPTS: usize = 200;

/// Off-host script URLs a body names, normalized and deduplicated in page order.
pub fn candidates(base: &str, fetched: &Fetched) -> Vec<String> {
    let Ok(base_url) = Url::parse(base) else {
        return Vec::new();
    };
    let content_type = fetched.header("content-type").unwrap_or("").to_lowercase();
    if !(content_type.contains("html") || content_type.is_empty()) {
        return Vec::new();
    }
    let body = String::from_utf8_lossy(&fetched.body);
    let extracted = extract_html(&base_url, &body);

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for script in extracted.scripts {
        let normalized = normalize_url(&script);
        if normalized.is_empty() || same_host(base, &normalized) {
            continue;
        }
        let Ok(url) = Url::parse(&normalized) else {
            continue;
        };
        if url.scheme() != "http" && url.scheme() != "https" {
            continue;
        }
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

/// Apply the pass cap (lifted by an unlimited scan) and the optional host allow-list.
///
/// The cap is applied before the allow-list, matching the Go pass: an allow-list
/// never widens the pass beyond its budget.
pub fn select(candidates: &[String], allowed_hosts: &[String], unlimited: bool) -> Vec<String> {
    let cap = if unlimited {
        candidates.len()
    } else {
        candidates.len().min(MAX_EXTERNAL_SCRIPTS)
    };
    let allowed: HashSet<String> = allowed_hosts
        .iter()
        .map(|host| host.to_lowercase())
        .collect();

    let mut seen: HashSet<&str> = HashSet::new();
    candidates
        .iter()
        .take(cap)
        .filter(|url| {
            allowed.is_empty()
                || Url::parse(url)
                    .ok()
                    .and_then(|parsed| parsed.host_str().map(str::to_lowercase))
                    .is_some_and(|host| allowed.contains(&host))
        })
        .filter(|url| seen.insert(url.as_str()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::Head;

    fn fetched(content_type: &str, body: &str) -> Fetched {
        Fetched {
            status: 200,
            headers: Head {
                status: 200,
                headers: vec![("content-type".to_string(), content_type.to_string())],
            },
            body: body.as_bytes().to_vec(),
            body_hash: "hash".to_string(),
        }
    }

    #[test]
    fn only_off_host_scripts_are_candidates() {
        let page = fetched(
            "text/html",
            r#"<script src="/app.js"></script>
               <script src="https://cdn.example.com/lib.js"></script>
               <script src="//cdn2.example.net/x.js"></script>
               <script src="data:text/javascript,void(0)"></script>"#,
        );
        let found = candidates("https://target.test/", &page);
        assert_eq!(
            found,
            vec![
                "https://cdn.example.com/lib.js".to_string(),
                "https://cdn2.example.net/x.js".to_string()
            ]
        );
    }

    #[test]
    fn a_same_host_script_with_a_port_is_not_external() {
        let page = fetched(
            "text/html",
            r#"<script src="https://target.test:8443/app.js"></script>"#,
        );
        assert!(candidates("https://target.test/", &page).is_empty());
    }

    #[test]
    fn a_json_body_names_no_scripts() {
        let page = fetched(
            "application/json",
            r#"{"src":"https://cdn.example.com/a.js"}"#,
        );
        assert!(candidates("https://target.test/", &page).is_empty());
    }

    #[test]
    fn the_cap_is_two_hundred_unless_unlimited() {
        let many: Vec<String> = (0..250)
            .map(|index| format!("https://cdn{index}.example/x.js"))
            .collect();
        assert_eq!(select(&many, &[], false).len(), MAX_EXTERNAL_SCRIPTS);
        assert_eq!(select(&many, &[], true).len(), 250);
    }

    #[test]
    fn an_allow_list_only_admits_named_hosts() {
        let found = vec![
            "https://a.example/x.js".to_string(),
            "https://b.example/y.js".to_string(),
        ];
        assert_eq!(
            select(&found, &["B.EXAMPLE".to_string()], false),
            vec!["https://b.example/y.js".to_string()]
        );
    }

    #[test]
    fn duplicates_across_pages_are_fetched_once() {
        let found = vec![
            "https://cdn.example/x.js".to_string(),
            "https://cdn.example/x.js".to_string(),
        ];
        assert_eq!(select(&found, &[], false).len(), 1);
    }
}
