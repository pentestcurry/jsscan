//! Archived bundles: a second, independent copy of a target's JavaScript.
//!
//! A live crawl sees the bundle the target serves today. The public archive often holds
//! the bundle it served months ago — still deployed on other hosts, still carrying the
//! credential that was later rotated out of the source. That is why this pass exists,
//! and why it is **off by default**: it is egress to a third party, so the operator opts
//! in rather than the scanner assuming.
//!
//! The shape of the work is two calls and one honesty rule:
//!
//! 1. **List** — ask the CDX index for JS/JSON captures of the domain, collapsed by
//!    digest so one body appears once, filtered to `statuscode:200` and
//!    `mimetype:(javascript|json)`.
//! 2. **Fetch** — replay one capture at `/{timestamp}id_/{original}`. The `id_` marker
//!    asks for the archived bytes rather than a rewritten page; without it the archive
//!    injects its own toolbar and rewrites URLs.
//! 3. **Record** — one row per capture, naming the timestamp, the archive's digest and
//!    the byte count. The body is not stored: the row is a pointer with a checksum, so a
//!    later reader can fetch the same bytes and know whether it got them.
//!
//! A body over the byte cap is **truncated and reported**, never accepted as complete —
//! a truncated scan that looks healthy is the failure this pass cannot afford.
//!
//! Ported from `internal/evidence/archived.go` (the index parse and the row
//! construction; the HTTP calls are the caller's, as everywhere else in this crate).

use crate::hostlists::Parsed;
use crate::openapi::Row;

/// The row source. The selector is `archived-bundles`; the rows say where they came from.
pub const SOURCE_ARCHIVED: &str = "wayback-archive";

/// The replay host, kept as a constant so a test never resolves it by accident.
pub const REPLAY_BASE: &str = "https://web.archive.org/web";

/// An honest identification for archive traffic. This is never the target's client, and
/// it never carries the target's credentials.
pub const USER_AGENT: &str = "jsscan-archive/1.0 (authorized security assessment)";

/// Most captures one listing may return.
pub const LIST_LIMIT: usize = 200;

/// Most bodies one collection pass may fetch.
pub const MAX_BODIES: usize = 25;

/// The byte ceiling for one body, and for a whole pass.
pub const MAX_BYTES: usize = 8 << 20;

/// One archived JS/JSON capture, as the CDX index describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchivedItem {
    pub timestamp: String,
    pub original: String,
    pub mimetype: String,
    pub digest: String,
}

impl ArchivedItem {
    /// Where the replay host serves this capture.
    pub fn replay_url(&self) -> String {
        format!("{REPLAY_BASE}/{}id_/{}", self.timestamp, self.original)
    }
}

/// A listing plus anything the operator should know about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveList {
    pub items: Vec<ArchivedItem>,
    pub warnings: Vec<String>,
}

/// Parse a CDX `output=json` listing of archived JS/JSON captures.
///
/// The response is an array whose first element is the header row — CDX's JSON output is
/// a table, not an array of objects — so the fields are read by name. The header is
/// lowercased and trimmed: unlike the Wayback adapter, this endpoint has been seen to
/// echo the requested field names with surrounding whitespace.
pub fn list_archived(limit: usize, body: &[u8]) -> ArchiveList {
    let limit = if limit == 0 { LIST_LIMIT } else { limit };
    let mut out = ArchiveList::default();

    let rows: Vec<Vec<String>> = match serde_json::from_slice(body) {
        Ok(rows) => rows,
        Err(error) => {
            out.warnings.push(format!("archived: cdx decode: {error}"));
            return out;
        }
    };
    if rows.len() < 2 {
        return out;
    }

    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (position, name) in rows[0].iter().enumerate() {
        index.insert(name.trim().to_lowercase(), position);
    }
    let at = |row: &[String], key: &str| -> String {
        index
            .get(key)
            .and_then(|position| row.get(*position))
            .map(|value| value.trim().to_string())
            .unwrap_or_default()
    };

    for row in &rows[1..] {
        let item = ArchivedItem {
            timestamp: at(row, "timestamp"),
            original: at(row, "original"),
            mimetype: at(row, "mimetype"),
            digest: at(row, "digest"),
        };
        if item.timestamp.is_empty() || item.original.is_empty() {
            continue;
        }
        out.items.push(item);
        if out.items.len() >= limit {
            break;
        }
    }
    out
}

/// One evidence row per fetched capture, with the body's length.
///
/// The row is a pointer, not a copy: the archive can be asked for the same capture
/// again, and the digest plus the byte count is what makes the two comparable.
pub fn archive_rows(bundles: &[(ArchivedItem, usize)]) -> Parsed {
    let mut out = Parsed::default();
    for (item, bytes) in bundles {
        let (host, path) = match url::Url::parse(&item.original) {
            Ok(parsed) => (
                parsed.host_str().unwrap_or_default().to_string(),
                parsed.path().to_string(),
            ),
            Err(_) => (String::new(), String::new()),
        };
        out.rows.push(Row {
            source: SOURCE_ARCHIVED.to_string(),
            host,
            kind: "archive".to_string(),
            url: item.original.clone(),
            path,
            title: item.mimetype.clone(),
            detail: format!(
                "archived {} · sha256 {} · {} bytes",
                item.timestamp, item.digest, bytes
            ),
            ..Default::default()
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_are_read_by_header_name() {
        let body = br#"[["digest","timestamp","mimetype","original"],
                        ["sha1:aaa","20240101000000","application/javascript","https://a.test/app.js"],
                        ["sha1:bbb","20240202000000","application/json","https://a.test/api/config"]]"#;
        let list = list_archived(0, body);

        assert_eq!(list.items.len(), 2);
        assert_eq!(list.items[0].timestamp, "20240101000000");
        assert_eq!(list.items[0].original, "https://a.test/app.js");
        assert_eq!(list.items[0].mimetype, "application/javascript");
        assert_eq!(list.items[0].digest, "sha1:aaa");
        assert!(list.warnings.is_empty());
    }

    #[test]
    fn a_capture_without_a_timestamp_or_original_is_skipped() {
        let body = br#"[["timestamp","original","mimetype","digest"],
                        ["","https://a.test/x.js","application/javascript","sha1:a"],
                        ["20240101000000","","application/javascript","sha1:b"],
                        ["20240101000000","https://a.test/ok.js","application/javascript","sha1:c"]]"#;
        let list = list_archived(0, body);
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].original, "https://a.test/ok.js");
    }

    #[test]
    fn the_listing_limit_is_honoured() {
        let mut body = String::from("[[\"timestamp\",\"original\",\"mimetype\",\"digest\"]");
        for index in 0..10 {
            body.push_str(&format!(
                ",[\"20240101000000\",\"https://a.test/{index}.js\",\"application/javascript\",\"sha1:{index}\"]"
            ));
        }
        body.push(']');
        assert_eq!(list_archived(3, body.as_bytes()).items.len(), 3);
    }

    #[test]
    fn invalid_json_is_a_warning_not_a_failure() {
        let list = list_archived(0, b"<html>archive is down</html>");
        assert!(list.items.is_empty());
        assert_eq!(list.warnings.len(), 1);
        assert!(list.warnings[0].contains("decode"));
    }

    #[test]
    fn an_empty_table_yields_nothing() {
        assert!(list_archived(0, b"[]").items.is_empty());
        assert!(list_archived(0, b"[[]]").items.is_empty());
    }

    #[test]
    fn the_listing_never_exceeds_its_default_when_asked_for_zero() {
        let mut body = String::from("[[\"timestamp\",\"original\",\"mimetype\",\"digest\"]");
        for index in 0..LIST_LIMIT + 10 {
            body.push_str(&format!(
                ",[\"20240101000000\",\"https://a.test/{index}.js\",\"application/javascript\",\"sha1:{index}\"]"
            ));
        }
        body.push(']');
        assert_eq!(
            list_archived(0, body.as_bytes()).items.len(),
            LIST_LIMIT,
            "zero means the default, not unlimited"
        );
    }

    #[test]
    fn a_row_is_a_pointer_with_its_digest_and_size() {
        let item = ArchivedItem {
            timestamp: "20240101000000".to_string(),
            original: "https://a.test/static/app.js".to_string(),
            mimetype: "application/javascript".to_string(),
            digest: "sha1:abc123".to_string(),
        };
        let parsed = archive_rows(&[(item, 4096)]);

        assert_eq!(parsed.rows.len(), 1);
        let row = &parsed.rows[0];
        assert_eq!(row.source, SOURCE_ARCHIVED);
        assert_eq!(row.kind, "archive");
        assert_eq!(row.host, "a.test");
        assert_eq!(row.path, "/static/app.js");
        assert_eq!(row.title, "application/javascript");
        assert_eq!(
            row.detail,
            "archived 20240101000000 · sha256 sha1:abc123 · 4096 bytes"
        );
        assert_eq!(row.status_code, 0, "the archive answered, not the target");
    }

    #[test]
    fn the_replay_url_asks_for_the_archived_bytes() {
        let item = ArchivedItem {
            timestamp: "20240101000000".to_string(),
            original: "https://a.test/app.js".to_string(),
            ..Default::default()
        };
        assert_eq!(
            item.replay_url(),
            "https://web.archive.org/web/20240101000000id_/https://a.test/app.js"
        );
    }

    #[test]
    fn an_unparseable_original_still_produces_a_row() {
        let item = ArchivedItem {
            timestamp: "20240101000000".to_string(),
            original: "not a url".to_string(),
            ..Default::default()
        };
        let parsed = archive_rows(&[(item, 10)]);
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.rows[0].host, "");
        assert_eq!(parsed.rows[0].path, "");
    }
}
