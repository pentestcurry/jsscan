//! Sitemap discovery: the `Sitemap:` lines in robots.txt, and sitemap documents.
//!
//! Ported from `parseRobots` and `parseSitemap` in `internal/crawl/extract.go`.
//!
//! Both readers are deliberately forgiving. A sitemap that is half-broken still names
//! URLs worth crawling, so the parser yields what it can rather than nothing — the Go
//! implementation has a loose `<loc>` regex behind its XML decoder for exactly that
//! reason, and that regex is what this port uses directly.
//!
//! **One known divergence.** Go decodes with `encoding/xml`, which matches element
//! names case-sensitively, then falls back to a case-insensitive `<loc>` regex. This
//! port always uses the case-insensitive form, so a document with `<LOC>` yields
//! entries here and none in Go's decoder path. Sitemap documents are lowercase by
//! convention, and the fallback exists because convention is not guaranteed — but the
//! difference is recorded rather than discovered later.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

use crate::html::resolve_ref;

#[allow(clippy::expect_used)]
fn loc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)<loc>\s*([^<]+)\s*</loc>").expect("loc regex"))
}

/// The `Sitemap:` entries in a robots.txt body, resolved against it.
pub fn parse_robots_sitemaps(base: &Url, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_lowercase();
        if !lower.starts_with("sitemap:") {
            continue;
        }
        // Slice on the *original* line using the matched prefix length, so the case of
        // the key does not matter but the URL keeps its own.
        let raw = line["sitemap:".len()..].trim();
        let Some(absolute) = resolve_ref(base, raw) else {
            continue;
        };
        if seen.insert(absolute.clone()) {
            out.push(absolute);
        }
    }
    out
}

/// Every `<loc>` in a sitemap document — a urlset or an index, both are just locs.
pub fn parse_sitemap(base: &Url, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for captures in loc_re().captures_iter(body.trim()) {
        let Some(raw) = captures.get(1) else {
            continue;
        };
        let Some(absolute) = resolve_ref(base, raw.as_str().trim()) else {
            continue;
        };
        if seen.insert(absolute.clone()) {
            out.push(absolute);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://a.test/robots.txt").expect("base")
    }

    #[test]
    fn sitemap_lines_are_read_case_insensitively_and_resolved() {
        let body =
            "# comment\nSitemap: /sitemap.xml\nsitemap: https://b.test/s.xml\nUser-agent: *\n";
        let found = parse_robots_sitemaps(&base(), body);
        assert_eq!(
            found,
            vec![
                "https://a.test/sitemap.xml".to_string(),
                "https://b.test/s.xml".to_string()
            ]
        );
    }

    #[test]
    fn a_robots_body_without_sitemaps_yields_nothing() {
        assert!(parse_robots_sitemaps(&base(), "User-agent: *\nDisallow: /x\n").is_empty());
    }

    #[test]
    fn a_urlset_yields_its_locs_in_order() {
        let body = r#"<?xml version="1.0"?>
            <urlset><url><loc>https://a.test/one</loc></url>
            <url><loc>https://a.test/two</loc></url></urlset>"#;
        assert_eq!(
            parse_sitemap(&base(), body),
            vec![
                "https://a.test/one".to_string(),
                "https://a.test/two".to_string()
            ]
        );
    }

    #[test]
    fn an_index_of_sitemaps_yields_the_nested_documents() {
        let body = r#"<sitemapindex><sitemap><loc>/s1.xml</loc></sitemap>
            <sitemap><loc>/s2.xml</loc></sitemap></sitemapindex>"#;
        assert_eq!(
            parse_sitemap(&base(), body),
            vec![
                "https://a.test/s1.xml".to_string(),
                "https://a.test/s2.xml".to_string()
            ]
        );
    }

    #[test]
    fn a_malformed_document_still_yields_what_it_can() {
        // Truncated XML: the loose reader keeps the entries before the break.
        let body = "<urlset><url><loc>https://a.test/kept</loc></url><url><loc>https://a.test/torn";
        let found = parse_sitemap(&base(), body);
        assert_eq!(found, vec!["https://a.test/kept".to_string()]);
    }

    #[test]
    fn duplicates_are_collapsed() {
        let body = "<urlset><url><loc>/x</loc></url><url><loc>/x</loc></url></urlset>";
        assert_eq!(
            parse_sitemap(&base(), body),
            vec!["https://a.test/x".to_string()]
        );
    }
}
