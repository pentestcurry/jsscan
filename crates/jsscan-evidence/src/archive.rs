//! Archive paths: which of them are evidence, and which are noise.
//!
//! An archive index is mostly not endpoints. The benchmark that produced the Go
//! comments found prose embedded in paths ("API throws error…"), trailing encoded
//! apostrophes and backslashes, percent-encoded spaces and quotes, and — the bulk of it
//! — static assets. A row built from any of those is not evidence of an endpoint; it is
//! evidence that the archive recorded a request for a file.
//!
//! Two rules carry the weight:
//!
//! - **The static check is by extension *or* prefix**, because bundles live under
//!   `/static/`, `/assets/`, `/_next/static/` and also under `/chunks/`, `/vendor~/`,
//!   `/main~/` — the last three being webpack's own directories.
//! - **The path is the dedupe key**, normalised by dropping a trailing slash, so
//!   `/api/x` and `/api/x/` are one endpoint rather than two.
//!
//! Ported from `internal/evidence/wayback.go`.

use crate::hostlists::Parsed;

const STATIC_EXTENSIONS: [&str; 27] = [
    "js", "mjs", "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "jfif", "ico", "woff",
    "woff2", "ttf", "eot", "map", "xml", "txt", "pdf", "zip", "gz", "br", "mp4", "webm", "mp3",
    "wasm",
];

const STATIC_PREFIXES: [&str; 12] = [
    "_next/static",
    "static",
    "assets",
    "main~",
    "vendor~",
    "chunk",
    "chunks",
    "fonts",
    "font",
    "images",
    "img",
    "css",
];

/// Is this path a static asset rather than an endpoint?
pub fn static_path(path: &str) -> bool {
    let path = path.trim();
    if path.is_empty() {
        return false;
    }

    let lower = path.to_lowercase();
    if let Some(dot) = lower.rfind('.') {
        let extension = &lower[dot + 1..];
        // `webm` and `wasm` are not in the Go extension list, which matters: a `.wasm`
        // path is a file, but the Go rule does not reject it, and a port that "improves"
        // the rule here would change which endpoints are stored.
        if STATIC_EXTENSIONS.contains(&extension) {
            return true;
        }
    }

    let rest = path.trim_start_matches('/');
    let first = rest.split('/').next().unwrap_or("");
    STATIC_PREFIXES
        .iter()
        .any(|prefix| first.eq_ignore_ascii_case(prefix))
}

/// Normalise a path into the dedupe key, or reject it as archive noise.
pub fn wayback_path(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw).ok()?;
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        return None;
    }
    if path != "/" {
        path = path.trim_end_matches('/').to_string();
    }
    if path.is_empty() || path == "/" {
        return None;
    }
    if path
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\r' | '\n' | '\'' | '"' | '`'))
    {
        return None;
    }

    let lower = path.to_lowercase();
    for noise in ["%20", "%22", "%27", "%5c"] {
        if lower.contains(noise) {
            return None;
        }
    }
    if lower.contains("throws") || path.ends_with('\\') {
        return None;
    }
    if static_path(&path) {
        return None;
    }
    Some(path)
}

/// Render a CDX mimetype as note text, or `""` when the archive reported none.
pub fn wayback_mimetype_detail(mimetype: &str) -> String {
    let mimetype = mimetype.trim();
    if mimetype.is_empty() {
        String::new()
    } else {
        format!("mimetype: {mimetype}")
    }
}

/// Parse one host's Wayback CDX response into URL evidence rows.
///
/// The query asks for `fl=original,statuscode,mimetype` with `collapse=urlkey`, so the
/// index has already deduped; the three fields are read by header name rather than by
/// position because CDX echoes back whatever `fl` requested and the order is not part of
/// its contract. The path is still the local dedupe key, because a collapsed index can
/// omit the query string that distinguished two originals.
pub fn wayback_cdx(host: &str, limit: usize, body: &[u8]) -> Parsed {
    let limit = if limit == 0 { 200 } else { limit };
    let mut out = Parsed::default();

    let table: Vec<Vec<String>> = match serde_json::from_slice(body) {
        Ok(table) => table,
        Err(error) => {
            out.warnings
                .push(format!("wayback {host}: invalid CDX JSON: {error}"));
            return out;
        }
    };
    if table.len() < 2 {
        return out;
    }

    let mut index: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (position, name) in table[0].iter().enumerate() {
        index.insert(name.as_str(), position);
    }
    let at = |row: &[String], key: &str| -> String {
        index
            .get(key)
            .and_then(|position| row.get(*position))
            .cloned()
            .unwrap_or_default()
    };

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for record in &table[1..] {
        if out.rows.len() >= limit {
            break;
        }
        let original = at(record, "original");
        if original.is_empty() {
            continue;
        }
        let Some(path) = wayback_path(&original) else {
            continue;
        };
        if !seen.insert(path.clone()) {
            continue;
        }
        out.rows.push(crate::openapi::Row {
            source: "wayback".to_string(),
            host: host.to_string(),
            kind: "url".to_string(),
            url: original,
            path,
            status_code: at(record, "statuscode").parse().unwrap_or(0),
            // A CDX mimetype is metadata, not a page title: the row has no fetched
            // document, so the title stays empty and the mimetype travels in the note.
            note: wayback_mimetype_detail(&at(record, "mimetype")),
            ..Default::default()
        });
    }
    out
}

/// Parse a Common Crawl index response: one JSON object per line.
pub fn commoncrawl(limit: usize, body: &[u8]) -> Parsed {
    let limit = if limit == 0 { 500 } else { limit };
    let mut out = Parsed::default();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for line in String::from_utf8_lossy(body).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Record>(line) else {
            continue;
        };
        if record.url.is_empty() {
            continue;
        }
        let Some(path) = wayback_path(&record.url) else {
            continue;
        };
        if !seen.insert(path.clone()) {
            continue;
        }
        let host = url::Url::parse(&record.url)
            .ok()
            .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
            .unwrap_or_default();

        out.rows.push(crate::openapi::Row {
            source: "commoncrawl".to_string(),
            host,
            kind: "url".to_string(),
            url: record.url,
            path,
            status_code: record.status.parse().unwrap_or(0),
            title: record.mime,
            ..Default::default()
        });
        if out.rows.len() >= limit {
            break;
        }
    }

    out
}

#[derive(serde::Deserialize)]
struct Record {
    #[serde(default)]
    url: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    mime: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_and_assets_are_not_endpoints() {
        assert!(static_path("/static/js/app.js"));
        assert!(static_path("/_next/static/chunk.js"));
        assert!(static_path("/logo.png"));
        assert!(static_path("/assets/x.css"));
        assert!(
            static_path("/app.wasm"),
            "a binary is a file, not an endpoint"
        );
        assert!(static_path("/clip.webm"));
        assert!(!static_path("/api/charges"));
        assert!(!static_path("/"));
    }

    #[test]
    fn a_trailing_slash_does_not_create_a_second_endpoint() {
        assert_eq!(
            wayback_path("https://a.test/api/x/").as_deref(),
            Some("/api/x")
        );
        assert_eq!(
            wayback_path("https://a.test/api/x").as_deref(),
            Some("/api/x")
        );
        assert_eq!(
            wayback_path("https://a.test/"),
            None,
            "the root is not an endpoint"
        );
    }

    #[test]
    fn archive_noise_is_rejected() {
        assert_eq!(wayback_path("https://a.test/API%20throws%20error"), None);
        assert_eq!(wayback_path("https://a.test/api/x%27"), None);
        assert_eq!(wayback_path("https://a.test/static/app.js"), None);
    }

    #[test]
    fn commoncrawl_rows_keep_the_path_and_dedupe_by_it() {
        let body = br#"{"url":"https://a.test/api/x","status":"200","mime":"application/json"}
{"url":"https://a.test/api/x/","status":"200","mime":"application/json"}
{"url":"https://a.test/static/app.js","status":"200","mime":"text/javascript"}
{"url":"https://a.test/api/y","status":"404","mime":"text/html"}"#;
        let parsed = commoncrawl(0, body);

        assert_eq!(
            parsed.rows.len(),
            2,
            "the static file and the duplicate are gone"
        );
        assert_eq!(parsed.rows[0].path, "/api/x");
        assert_eq!(parsed.rows[0].status_code, 200);
        assert_eq!(
            parsed.rows[1].status_code, 404,
            "a 404 is still evidence of a path"
        );
        assert_eq!(parsed.rows[1].host, "a.test");
    }

    #[test]
    fn the_limit_stops_the_parse() {
        let mut body = String::new();
        for index in 0..10 {
            body.push_str(&format!(
                "{{\"url\":\"https://a.test/api/{index}\",\"status\":\"200\",\"mime\":\"x\"}}\n"
            ));
        }
        assert_eq!(commoncrawl(3, body.as_bytes()).rows.len(), 3);
    }

    #[test]
    fn a_malformed_line_is_skipped_rather_than_failing_the_parse() {
        let body = b"not json\n{\"url\":\"https://a.test/api/z\",\"status\":\"200\"}\n";
        assert_eq!(commoncrawl(0, body).rows.len(), 1);
    }

    #[test]
    fn wayback_rows_are_read_by_header_name_not_position() {
        let body = br#"[["mimetype","original","statuscode"],
                        ["application/json","https://a.test/api/x","200"],
                        ["text/html","https://a.test/api/x/","200"],
                        ["text/javascript","https://a.test/static/app.js","200"]]"#;
        let parsed = wayback_cdx("a.test", 0, body);

        assert_eq!(
            parsed.rows.len(),
            1,
            "the duplicate path and the static file are gone"
        );
        let row = &parsed.rows[0];
        assert_eq!(row.source, "wayback");
        assert_eq!(row.kind, "url");
        assert_eq!(row.host, "a.test");
        assert_eq!(row.path, "/api/x");
        assert_eq!(row.status_code, 200);
        assert_eq!(row.note, "mimetype: application/json");
        assert_eq!(
            row.title, "",
            "a CDX row has no fetched document, so it has no title"
        );
    }

    #[test]
    fn a_wayback_row_without_a_mimetype_has_no_note() {
        let body = br#"[["original","statuscode","mimetype"],["https://a.test/api/x","200",""]]"#;
        let parsed = wayback_cdx("a.test", 0, body);
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.rows[0].note, "");
    }

    #[test]
    fn the_wayback_limit_stops_the_parse() {
        let mut body = String::from("[[\"original\",\"statuscode\",\"mimetype\"]");
        for index in 0..10 {
            body.push_str(&format!(
                ",[\"https://a.test/api/{index}\",\"200\",\"text/html\"]"
            ));
        }
        body.push(']');
        assert_eq!(wayback_cdx("a.test", 3, body.as_bytes()).rows.len(), 3);
    }

    #[test]
    fn invalid_wayback_json_is_a_warning_naming_the_host() {
        let parsed = wayback_cdx("a.test", 0, b"<html>rate limited</html>");
        assert!(parsed.rows.is_empty());
        assert_eq!(parsed.warnings.len(), 1);
        assert!(parsed.warnings[0].contains("a.test"));
    }

    #[test]
    fn a_wayback_row_without_an_original_is_skipped() {
        let body = br#"[["original","statuscode","mimetype"],["","200","text/html"]]"#;
        assert!(wayback_cdx("a.test", 0, body).rows.is_empty());
    }
}
