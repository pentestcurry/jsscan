//! HTML extraction: links, scripts, titles, inline script bodies.
//!
//! Ported from `internal/crawl/extract.go` with the regexes copied **verbatim** —
//! they decide what the crawler sees, and a "close enough" pattern changes the
//! frontier silently.
//!
//! The behaviour that matters beyond the patterns:
//!
//! - **Inline `<script>` bodies are extracted only when there is no `src`.** A block
//!   with a `src` is a reference, not code; its body is empty or a fallback.
//! - **References are resolved against the page and filtered by scheme.** `#frag`,
//!   `javascript:`, `mailto:`, `tel:` and `data:` are dropped, and anything that
//!   resolves to a non-HTTP scheme with them.
//! - **Links and scripts dedupe separately.** The same URL can legitimately be both a
//!   page and a script, so the `seen` keys are namespaced.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

#[allow(clippy::expect_used)]
fn re_href() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<(?:a|area|link)\b[^>]*\bhref\s*=\s*["']([^"']+)["']"#).expect("href")
    })
}

#[allow(clippy::expect_used)]
fn re_action() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<form\b[^>]*\baction\s*=\s*["']([^"']+)["']"#).expect("action")
    })
}

#[allow(clippy::expect_used)]
fn re_script() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).expect("script")
    })
}

#[allow(clippy::expect_used)]
fn re_title() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title"))
}

#[allow(clippy::expect_used)]
fn re_abs_url() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"https?://[^\s"'<>]+"#).expect("absolute url"))
}

#[allow(clippy::expect_used)]
fn re_script_tag() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>").expect("script tag"))
}

#[allow(clippy::expect_used)]
fn re_script_src_attr() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bsrc\s*=").expect("script src attr"))
}

/// What one HTML body offers the crawl.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// Same-host follow candidates.
    pub links: Vec<String>,
    /// Script sources, which may be cross-host.
    pub scripts: Vec<String>,
    pub title: String,
}

/// Inline `<script>` bodies — the ones with no `src`. They commonly hold API keys and
/// runtime config, so they are read as JavaScript by the extractors.
pub fn extract_inline_scripts(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for captures in re_script_tag().captures_iter(body) {
        let attributes = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        if re_script_src_attr().is_match(attributes) {
            continue;
        }
        let script = captures.get(2).map(|m| m.as_str()).unwrap_or("").trim();
        if !script.is_empty() {
            out.push(script.to_string());
        }
    }
    out
}

/// Extract links, scripts and the title from one page.
pub fn extract_html(base: &Url, body: &str) -> Extracted {
    let mut out = Extracted::default();

    if let Some(captures) = re_title().captures(body) {
        if let Some(title) = captures.get(1) {
            out.title = strip_tags(title.as_str());
        }
    }

    let mut seen: HashSet<String> = HashSet::new();

    let mut add_link = |raw: &str| {
        if let Some(absolute) = resolve_ref(base, raw) {
            if seen.insert(absolute.clone()) {
                out.links.push(absolute);
            }
        }
    };
    for captures in re_href().captures_iter(body) {
        if let Some(value) = captures.get(1) {
            add_link(value.as_str());
        }
    }
    for captures in re_action().captures_iter(body) {
        if let Some(value) = captures.get(1) {
            add_link(value.as_str());
        }
    }

    let mut add_script = |raw: &str| {
        if let Some(absolute) = resolve_ref(base, raw) {
            // Scripts dedupe separately: one URL can be both a page and a script.
            if seen.insert(format!("s:{absolute}")) {
                out.scripts.push(absolute);
            }
        }
    };
    for captures in re_script().captures_iter(body) {
        if let Some(value) = captures.get(1) {
            add_script(value.as_str());
        }
    }
    // Bare JavaScript URLs in page text or inline config.
    for found in re_abs_url().find_iter(body) {
        let candidate = found.as_str();
        if crate::is_js_url(candidate) {
            add_script(candidate);
        }
    }

    out
}

/// Resolve a reference against the page. `None` means "not a followable URL".
pub fn resolve_ref(base: &Url, reference: &str) -> Option<String> {
    let reference = reference.trim();
    if reference.is_empty() {
        return None;
    }
    let lower = reference.to_lowercase();
    if reference.starts_with('#')
        || lower.starts_with("javascript:")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
    {
        return None;
    }
    let mut url = base.join(reference).ok()?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    url.set_fragment(None);
    Some(url.to_string())
}

/// Strip tags and collapse whitespace, as the Go title extractor does.
pub fn strip_tags(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut inside = false;
    for ch in value.chars() {
        match ch {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://a.test/dir/page.html").expect("base")
    }

    #[test]
    fn links_are_resolved_against_the_page_and_deduped() {
        let body = r##"
            <a href="/x">x</a>
            <area href="/x">
            <link rel="stylesheet" href="style.css">
            <a href="#frag">no</a>
            <a href="mailto:a@b.test">no</a>
            <a href="javascript:void(0)">no</a>
            <form action="/submit"></form>
        "##;
        let out = extract_html(&base(), body);
        assert_eq!(
            out.links,
            vec![
                "https://a.test/x".to_string(),
                "https://a.test/dir/style.css".to_string(),
                "https://a.test/submit".to_string(),
            ]
        );
    }

    #[test]
    fn scripts_are_extracted_and_kept_separate_from_links() {
        let body = r#"<script src="/app.js"></script><a href="/app.js">x</a>"#;
        let out = extract_html(&base(), body);
        assert_eq!(out.scripts, vec!["https://a.test/app.js".to_string()]);
        assert_eq!(out.links, vec!["https://a.test/app.js".to_string()]);
    }

    #[test]
    fn bare_javascript_urls_in_text_become_scripts() {
        let body = r#"<p>see https://cdn.test/lib.js for details</p>"#;
        let out = extract_html(&base(), body);
        assert!(out.scripts.contains(&"https://cdn.test/lib.js".to_string()));
    }

    #[test]
    fn inline_scripts_are_bodies_without_a_src() {
        let body = r#"
            <script src="/external.js"></script>
            <script>var key = "sk-live";</script>
            <script type="module">  </script>
        "#;
        let scripts = extract_inline_scripts(body);
        assert_eq!(scripts, vec!["var key = \"sk-live\";".to_string()]);
    }

    #[test]
    fn the_title_is_stripped_and_collapsed() {
        let body = "<html><head><title>  Hello   <b>World</b>  </title></head></html>";
        assert_eq!(extract_html(&base(), body).title, "Hello World");
    }
}
