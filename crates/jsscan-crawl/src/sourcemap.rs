//! Reading source maps: where the map is, and what is in it.
//!
//! The URL search order is the Go one and it matters: the `SourceMap` header is an
//! operator-supplied statement about this exact response, a trailing comment is a build
//! artifact, and `app.js.map` is a guess. Checking them in that order means a site that
//! moves its maps still gets them found by the header, and a site that lies in a comment
//! does not override what the server said.
//!
//! `sourcesContent` is the prize: a map that embeds its sources hands over the original
//! JavaScript without a second request, which is how a credential that was compiled out
//! of the bundle but left in the map is found at all.

use serde::Deserialize;

use crate::http1::Head;

/// A parsed source map.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SourceMapPayload {
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default, rename = "sourcesContent")]
    pub sources_content: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub mappings: String,
    #[serde(default)]
    pub file: String,
    #[serde(default, rename = "sourceRoot")]
    pub source_root: String,
}

impl SourceMapPayload {
    /// The embedded original source at index `index`, if the map carries one.
    pub fn content(&self, index: usize) -> Option<&str> {
        self.sources_content
            .get(index)
            .map(|content| content.as_str())
            .filter(|content| !content.is_empty())
    }
}

/// Parse a map body. A JSON document that is not a map still parses into an empty one,
/// so callers must check `version`/`sources` rather than trusting `Some`.
pub fn parse_payload(body: &[u8]) -> Option<SourceMapPayload> {
    serde_json::from_slice(body).ok()
}

/// Where this response's source map lives, or empty for none.
pub fn extract_source_map_url(headers: &Head, body: &str, source_url: &str) -> String {
    if let Some(value) = headers.header("sourcemap") {
        if !value.is_empty() {
            return resolve(source_url, value);
        }
    }
    if let Some(value) = headers.header("x-sourcemap") {
        if !value.is_empty() {
            return resolve(source_url, value);
        }
    }

    if let Some(found) = comment_url(body) {
        return resolve(source_url, &found);
    }

    // The convention: a `.map` beside the script.
    if source_url.ends_with(".js") {
        return format!("{source_url}.map");
    }

    String::new()
}

/// The first `//# sourceMappingURL=` comment in a body.
#[allow(clippy::expect_used)]
fn comment_url(body: &str) -> Option<String> {
    use std::sync::OnceLock;
    static PATTERN: OnceLock<regex::Regex> = OnceLock::new();
    let pattern = PATTERN.get_or_init(|| {
        regex::Regex::new(r"//#\s*sourceMappingURL\s*=\s*(\S+)").expect("static pattern")
    });
    pattern
        .captures(body)
        .and_then(|captures| captures.get(1))
        .map(|found| found.as_str().to_string())
}

/// Resolve a reference against a base; empty if either does not parse.
fn resolve(base: &str, reference: &str) -> String {
    let Ok(base) = url::Url::parse(base) else {
        return String::new();
    };
    match base.join(reference) {
        Ok(url) => url.to_string(),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(pairs: &[(&str, &str)]) -> Head {
        Head {
            status: 200,
            headers: pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        }
    }

    const PAGE: &str = "https://a.test/static/js/app.js";

    #[test]
    fn the_header_wins_over_the_comment() {
        let headers = head(&[("sourcemap", "/maps/app.js.map")]);
        let body = "//# sourceMappingURL=/other.map";
        assert_eq!(
            extract_source_map_url(&headers, body, PAGE),
            "https://a.test/maps/app.js.map"
        );
    }

    #[test]
    fn x_sourcemap_is_checked_second() {
        let headers = head(&[("x-sourcemap", "/x.map")]);
        assert_eq!(
            extract_source_map_url(&headers, "//# sourceMappingURL=/c.map", PAGE),
            "https://a.test/x.map"
        );
    }

    #[test]
    fn a_comment_is_found_when_no_header_says() {
        let body = "var a=1;\n//# sourceMappingURL=app.js.map\n";
        assert_eq!(
            extract_source_map_url(&head(&[]), body, PAGE),
            "https://a.test/static/js/app.js.map"
        );
    }

    #[test]
    fn the_convention_applies_only_to_js() {
        assert_eq!(
            extract_source_map_url(&head(&[]), "", PAGE),
            "https://a.test/static/js/app.js.map"
        );
        assert_eq!(
            extract_source_map_url(&head(&[]), "", "https://a.test/style.css"),
            "",
            "a stylesheet gets no guessed map"
        );
    }

    #[test]
    fn a_v3_map_parses_with_embedded_sources() {
        let body = br#"{"version":3,"file":"app.js","sources":["webpack://app/./src/api.ts"],
                       "sourcesContent":["export const key = 'x';"],"names":[],"mappings":"AAAA"}"#;
        let map = parse_payload(body).expect("parse");

        assert_eq!(map.version, 3);
        assert_eq!(map.sources, vec!["webpack://app/./src/api.ts"]);
        assert_eq!(map.content(0), Some("export const key = 'x';"));
        assert_eq!(map.mappings, "AAAA");
    }

    #[test]
    fn a_map_without_contents_reports_none() {
        let body = br#"{"version":3,"sources":["a.ts"],"mappings":""}"#;
        let map = parse_payload(body).expect("parse");
        assert_eq!(map.content(0), None, "an absent source is not an empty one");
    }
}
