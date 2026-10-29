//! `POST /api/scans/{id}/scope` — fold a published scope file onto the exclusions.
//!
//! Ported from `handleScopeImport`. The import merges rather than replaces: the exclusion
//! setters replace, so this reads what the scan already keeps, merges the file into it, and
//! writes the union back. Exclusions an operator added by hand are user data, and a
//! one-line import must not be able to erase them.
//!
//! A line starting with `!`, or prefixed `out of scope:`, is an exclusion; blank lines and
//! `#` comments are dropped; everything else is in-scope context and is counted, not
//! stored (the scan's own enumeration is the in-scope list).

use std::collections::HashSet;

use jsscan_store::Store;
use serde_json::json;

use crate::Response;

/// Go's upload bound; a larger body is truncated rather than rejected, as the Go reader
/// truncates.
const MAX_BODY: usize = 1 << 20;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedScope {
    pub in_scope: Vec<String>,
    pub excluded: Vec<String>,
}

pub fn parse_scope_text(text: &str) -> ParsedScope {
    let mut parsed = ParsedScope::default();
    for raw in text.split('\n') {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(value) = line.strip_prefix('!') {
            let value = value.trim();
            if !value.is_empty() {
                parsed.excluded.push(value.to_string());
            }
            continue;
        }
        const PREFIX: &str = "out of scope:";
        if line.len() >= PREFIX.len() {
            let head: String = line.chars().take(PREFIX.chars().count()).collect();
            if head.eq_ignore_ascii_case(PREFIX) {
                let value = line[PREFIX.len()..].trim();
                if !value.is_empty() {
                    parsed.excluded.push(value.to_string());
                }
                continue;
            }
        }
        parsed.in_scope.push(line.to_string());
    }
    parsed
}

/// Lowercase, trim and de-duplicate two lists, keeping the first spelling of each entry.
pub fn merge_unique(existing: &[String], imported: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(existing.len() + imported.len());
    for value in existing.iter().chain(imported.iter()) {
        let value = value.trim().to_lowercase();
        if value.is_empty() || !seen.insert(value.clone()) {
            continue;
        }
        out.push(value);
    }
    out
}

/// Apply one scope file and answer the counts the dashboard shows.
pub fn import(store: &Store, scan_id: &str, body: &[u8]) -> Response {
    let body = &body[..body.len().min(MAX_BODY)];
    let parsed = parse_scope_text(&String::from_utf8_lossy(body));

    let mut host_excluded = Vec::new();
    let mut url_excluded = Vec::new();
    for line in &parsed.excluded {
        if line.contains('/') || line.contains('*') {
            url_excluded.push(line.clone());
        } else {
            host_excluded.push(line.clone());
        }
    }

    if !host_excluded.is_empty() {
        let existing = match jsscan_store::load_exclusions(store, scan_id) {
            Ok(existing) => existing,
            Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
        };
        let merged = merge_unique(&existing, &host_excluded);
        if let Err(error) = store.set_exclusions(scan_id, &merged) {
            return Response::json(500, json!({ "error": error.to_string() }));
        }
    }
    if !url_excluded.is_empty() {
        let existing = match jsscan_store::load_url_exclusions(store, scan_id) {
            Ok(existing) => existing,
            Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
        };
        let merged = merge_unique(&existing, &url_excluded);
        if let Err(error) = store.set_url_exclusions(scan_id, &merged) {
            return Response::json(500, json!({ "error": error.to_string() }));
        }
    }

    Response::json(
        200,
        json!({
            "scan_id": scan_id,
            "in_scope_lines": parsed.in_scope.len(),
            "excluded_lines": parsed.excluded.len(),
            "excluded_hosts": host_excluded.len(),
            "excluded_urls": url_excluded.len(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_file_separates_exclusions_from_context() {
        let parsed = parse_scope_text(
            "# comment\n\n*.example.com\n! legacy.example.com\nOut of Scope: old.example.com\nhttps://example.com/private\n",
        );
        assert_eq!(
            parsed.in_scope,
            vec![
                "*.example.com".to_string(),
                "https://example.com/private".to_string()
            ]
        );
        assert_eq!(
            parsed.excluded,
            vec![
                "legacy.example.com".to_string(),
                "old.example.com".to_string()
            ]
        );
    }

    #[test]
    fn merging_keeps_what_the_operator_already_had() {
        let existing = vec!["Hand.Example".to_string()];
        let imported = vec!["legacy.example".to_string(), "hand.example".to_string()];
        assert_eq!(
            merge_unique(&existing, &imported),
            vec!["hand.example".to_string(), "legacy.example".to_string()]
        );
    }

    #[test]
    fn importing_adds_to_the_scan_and_counts_the_file() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store
            .set_exclusions("s1", &["kept.example".to_string()])
            .expect("seed");

        let body = b"*.a.test\n! legacy.a.test\nout of scope: https://a.test/private\n";
        let response = import(&store, "s1", body);
        assert_eq!(response.status, 200);
        let value: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(value["in_scope_lines"], 1);
        assert_eq!(value["excluded_lines"], 2);
        assert_eq!(value["excluded_hosts"], 1);
        assert_eq!(value["excluded_urls"], 1);

        assert_eq!(
            jsscan_store::load_exclusions(&store, "s1").expect("hosts"),
            vec!["kept.example", "legacy.a.test"],
            "the hand-written exclusion survives the import"
        );
        assert_eq!(
            jsscan_store::load_url_exclusions(&store, "s1").expect("urls"),
            vec!["https://a.test/private"]
        );
    }
}
