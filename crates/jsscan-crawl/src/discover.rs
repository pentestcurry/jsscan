//! What a fetched body tells the crawl to visit next.
//!
//! The join between the fetch loop and the extractors, written as a pure function so
//! the rules can be tested without a socket: an HTML body yields its links and scripts,
//! a sitemap yields its `<loc>` entries, and every candidate passes the same filter —
//! same host, robots-allowed, sitting on a real path.
//!
//! Three rules that are easy to lose:
//!
//! - **robots applies to discovered URLs too**, not just to seeds. A crawler that
//!   filters seeds but follows a disallowed link has not honoured the policy.
//! - **A cross-host link is recorded by the fetch stage, not crawled.** Following it
//!   silently widens the scan beyond the operator's scope.
//! - **The priority comes from the URL, the depth from the parent.** A sitemap found at
//!   depth 3 is still a sitemap.

use std::collections::HashSet;

use url::Url;

use crate::fetch::Fetched;
use crate::html::extract_html;
use crate::normalize::{normalize_url, priority_of, same_host};
use crate::robots::{allowed, Rule};
use crate::sitemap::parse_sitemap;

/// A URL to enqueue: `(url, priority, depth)`.
pub type Next = (String, u32, u32);

/// The URLs a body names, filtered and deduped.
pub fn discover(base: &str, fetched: &Fetched, robots: &[Rule], depth: u32) -> Vec<Next> {
    let Ok(base_url) = Url::parse(base) else {
        return Vec::new();
    };
    let content_type = fetched.header("content-type").unwrap_or("").to_lowercase();
    let child_depth = depth.saturating_add(1);

    // A sitemap is XML whatever the header says; the parser sniffs `<loc>` itself.
    let candidates: Vec<String> =
        if content_type.contains("xml") || looks_like_sitemap(&fetched.body) {
            parse_sitemap(&base_url, &String::from_utf8_lossy(&fetched.body))
        } else if content_type.contains("html") || content_type.is_empty() {
            let body = String::from_utf8_lossy(&fetched.body);
            let extracted = extract_html(&base_url, &body);
            extracted
                .links
                .into_iter()
                .chain(extracted.scripts)
                .collect()
        } else {
            Vec::new()
        };

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for candidate in candidates {
        let normalized = normalize_url(&candidate);
        if normalized.is_empty() {
            continue;
        }
        if !same_host(base, &normalized) {
            continue;
        }
        let Ok(url) = Url::parse(&normalized) else {
            continue;
        };
        if !allowed(url.path(), robots) {
            continue;
        }
        if !seen.insert(normalized.clone()) {
            continue;
        }
        out.push((normalized.clone(), priority_of(&normalized), child_depth));
    }

    out
}

/// The scripts a JavaScript body loads outside the document: `serviceWorker.register`,
/// `importScripts`, `new Worker`/`SharedWorker`.
///
/// The AST names them as raw literals; this resolves each against the body URL and
/// applies the same filters page discovery uses — same host, robots-allowed, deduped —
/// so a service worker is crawled and analysed like any other script.
pub fn worker_scripts(base: &str, body: &str, robots: &[Rule], depth: u32) -> Vec<Next> {
    let Ok(base_url) = Url::parse(base) else {
        return Vec::new();
    };
    let child_depth = depth.saturating_add(1);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for raw in jsscan_jsparse::walk::extract_worker_scripts(body) {
        let Ok(joined) = base_url.join(&raw) else {
            continue;
        };
        let normalized = normalize_url(joined.as_str());
        if normalized.is_empty() || !same_host(base, &normalized) {
            continue;
        }
        let Ok(url) = Url::parse(&normalized) else {
            continue;
        };
        if !allowed(url.path(), robots) {
            continue;
        }
        if !seen.insert(normalized.clone()) {
            continue;
        }
        out.push((normalized.clone(), priority_of(&normalized), child_depth));
    }

    out
}

/// A sitemap served as `text/plain` or `application/octet-stream` still parses.
fn looks_like_sitemap(body: &[u8]) -> bool {
    let head = &body[..body.len().min(512)];
    let text = String::from_utf8_lossy(head).to_lowercase();
    text.contains("<urlset") || text.contains("<sitemapindex")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::Head;

    fn head(content_type: &str) -> Head {
        Head {
            status: 200,
            headers: vec![("content-type".to_string(), content_type.to_string())],
        }
    }

    fn fetched(content_type: &str, body: &str) -> Fetched {
        Fetched {
            status: 200,
            headers: head(content_type),
            body: body.as_bytes().to_vec(),
            body_hash: "hash".to_string(),
        }
    }

    #[test]
    fn html_links_and_scripts_are_followed_on_the_same_host() {
        let body = r#"<a href="/a">a</a><script src="/app.js"></script>
                      <a href="https://other.test/x">off</a>"#;
        let found = discover("https://a.test/page", &fetched("text/html", body), &[], 0);

        let urls: Vec<&str> = found.iter().map(|(url, _, _)| url.as_str()).collect();
        assert!(urls.contains(&"https://a.test/a"), "{urls:?}");
        assert!(urls.contains(&"https://a.test/app.js"), "{urls:?}");
        assert!(
            !urls.iter().any(|url| url.contains("other.test")),
            "a cross-host link must not be crawled: {urls:?}"
        );
        assert!(found.iter().all(|(_, _, depth)| *depth == 1));
    }

    #[test]
    fn a_robots_disallowed_link_is_dropped() {
        let robots = crate::robots::parse_policy("User-agent: *\nDisallow: /private\n");
        let body = r#"<a href="/private/x">no</a><a href="/public/y">yes</a>"#;
        let found = discover(
            "https://a.test/page",
            &fetched("text/html", body),
            &robots,
            0,
        );

        let urls: Vec<&str> = found.iter().map(|(url, _, _)| url.as_str()).collect();
        assert_eq!(
            urls,
            vec!["https://a.test/public/y"],
            "robots applies to links too"
        );
    }

    #[test]
    fn a_sitemap_yields_its_locs_even_without_an_xml_header() {
        let body = "<?xml version=\"1.0\"?><urlset><url><loc>/one</loc></url></urlset>";
        let found = discover(
            "https://a.test/sitemap.xml",
            &fetched("application/octet-stream", body),
            &[],
            2,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "https://a.test/one");
        assert_eq!(found[0].2, 3, "depth comes from the parent");
    }

    #[test]
    fn priority_comes_from_the_url() {
        let body = r#"<a href="/robots.txt">r</a><a href="/api/x">a</a>"#;
        let found = discover("https://a.test/", &fetched("text/html", body), &[], 0);
        let by_url: std::collections::HashMap<&str, u32> = found
            .iter()
            .map(|(url, priority, _)| (url.as_str(), *priority))
            .collect();
        assert_eq!(by_url.get("https://a.test/robots.txt"), Some(&0));
        assert_eq!(by_url.get("https://a.test/api/x"), Some(&3));
    }

    #[test]
    fn a_binary_body_names_nothing() {
        let found = discover(
            "https://a.test/x",
            &fetched("image/png", "\u{0}\u{1}"),
            &[],
            0,
        );
        assert!(found.is_empty());
    }

    #[test]
    fn worker_scripts_resolve_against_the_body_url() {
        let body = r#"
            navigator.serviceWorker.register("/sw.js");
            importScripts("/vendor/a.js", "/vendor/b.js");
            const w = new Worker("workers/parse.js");
            const n = new Worker(workerPath);
            serviceWorker.register("https://cdn.other.test/lib.js");
        "#;
        let found = worker_scripts("https://a.test/app/main.js", body, &[], 0);
        let urls: Vec<&str> = found.iter().map(|(url, _, _)| url.as_str()).collect();
        assert!(urls.contains(&"https://a.test/sw.js"), "{urls:?}");
        assert!(urls.contains(&"https://a.test/vendor/a.js"), "{urls:?}");
        assert!(urls.contains(&"https://a.test/vendor/b.js"), "{urls:?}");
        assert!(
            urls.contains(&"https://a.test/app/workers/parse.js"),
            "{urls:?}"
        );
        assert_eq!(
            found.len(),
            4,
            "variables and cross-host URLs are not followed: {urls:?}"
        );
        assert!(found.iter().all(|(_, _, depth)| *depth == 1));
    }
}
