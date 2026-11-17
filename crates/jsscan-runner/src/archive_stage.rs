//! The archived-bundle pass: the code the public archive kept.
//!
//! Ported from `collectArchivedBundles`. Off unless the scan opted in. The archive kept
//! bundles the site has since removed, and a removed bundle is where a stale key and a
//! retired endpoint still live.
//!
//! Everything here is analysis of bytes already in hand: no request goes to the target, and
//! the row says `wayback-archive` as its source so nobody mistakes the capture for a live
//! page.

use std::collections::HashMap;
use std::time::Duration;

use jsscan_evidence::archived::ArchivedItem;
use jsscan_store::Store;
use serde_json::json;

/// At most this many captures are fetched per scan (the reference pass uses 25).
pub const MAX_BODIES: usize = 25;
pub const DEFAULT_LIMIT: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveOutcome {
    pub bundles: usize,
    pub urls: usize,
    pub secrets: usize,
    pub params: usize,
    pub routes: usize,
    pub findings: usize,
    pub warnings: Vec<String>,
}

pub fn run<F>(
    store: &Store,
    scan_id: &str,
    domain: &str,
    names: &std::collections::HashSet<String>,
    mut fetch: F,
) -> ArchiveOutcome
where
    F: FnMut(&str, &[(String, String)]) -> Result<(u16, Vec<u8>), String>,
{
    let mut outcome = ArchiveOutcome::default();
    if domain.is_empty() {
        return outcome;
    }
    let (bundles, warnings) = jsscan_evidence::fetch::collect_archived_bodies(
        domain,
        DEFAULT_LIMIT,
        MAX_BODIES,
        &mut fetch,
    );
    outcome.warnings = warnings;
    outcome.bundles = bundles.len();
    if bundles.is_empty() {
        return outcome;
    }

    let mut seen_signals: HashMap<String, ()> = HashMap::new();
    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);

    for (item, body) in bundles {
        let row = archive_row(&item, &body);
        if writer.add_url(row).is_ok() {
            outcome.urls += 1;
        }

        let url = &item.original;
        outcome.secrets += crate::scan_and_store(store, scan_id, url, &body, names);
        let text = String::from_utf8_lossy(&body).to_string();
        outcome.params += crate::params::store_params(store, scan_id, url, &text);
        outcome.routes += crate::routes::store_routes(store, scan_id, url, &text, &[]);

        // The body-shape analysers, the ones that need no response headers.
        let mut found = jsscan_signals::analyze_js(url, &text);
        found.extend(jsscan_signals::classify_leak(url, &text));
        found.extend(jsscan_signals::parse_openapi(url, &body));
        found.extend(jsscan_signals::analyze_jwt(&text, url));
        let found = jsscan_signals::dedupe_host_findings(found, &mut seen_signals);
        let mut found: Vec<jsscan_signals::Finding> = found;
        jsscan_signals::score(&mut found);
        let findings = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
        for finding in found {
            let Ok(row) = serde_json::from_value::<jsscan_core::model::FindingRow>(json!({
                "kind": finding.kind,
                "severity": finding.severity,
                "score": finding.score,
                "host": finding.host,
                "url": finding.url,
                "param": finding.param,
                "evidence": finding.evidence,
                "detail": finding.detail,
            })) else {
                continue;
            };
            if findings.add_finding(row).is_ok() {
                outcome.findings += 1;
            }
        }
        let _ = findings.flush();
    }
    let _ = writer.flush();
    outcome
}

/// A capture recorded honestly: the original URL, the archive as the source, the mimetype the
/// CDX index stated, and the body's own hash.
fn archive_row(item: &ArchivedItem, body: &[u8]) -> jsscan_core::model::UrlRow {
    use sha2::Digest;
    let host = url::Url::parse(&item.original)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
        .unwrap_or_default();
    let kind = if item.mimetype.to_lowercase().contains("json") {
        "other"
    } else {
        "js"
    };
    let mut hasher = sha2::Sha256::new();
    hasher.update(body);
    let hash = format!("{:x}", hasher.finalize());
    serde_json::from_value(json!({
        "host": host,
        "url": item.original,
        "status_code": 200,
        "content_type": item.mimetype,
        "title": item.mimetype,
        "kind": kind,
        "source": "wayback-archive",
        "body_hash": hash,
    }))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn store_with_scan(dir: &TestDir) -> Store {
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("ar1", &options).expect("create");
        store
    }

    fn cdx(original: &str) -> String {
        format!(
            r#"[["timestamp","original","mimetype","digest"],["20240101000000","{original}","application/javascript","D1"]]"#
        )
    }

    #[test]
    fn an_archived_bundle_is_stored_analysed_and_attributed_to_the_archive() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let listing = cdx("https://a.test/static/old-bundle.js");
        let outcome = run(
            &store,
            "ar1",
            "a.test",
            &std::collections::HashSet::new(),
            |url, _headers| {
                if url.contains("cdx") {
                    Ok((200, listing.clone().into_bytes()))
                } else {
                    Ok((
                    200,
                    br#"fetch("/api/retired"); const key = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";"#.to_vec(),
                ))
                }
            },
        );

        assert_eq!(outcome.bundles, 1);
        assert_eq!(outcome.urls, 1);
        assert!(outcome.secrets >= 1, "a stale key in a removed bundle");
        assert!(outcome.routes >= 1, "a retired endpoint is still a route");

        let rows = jsscan_store::read_urls::load_urls(&store, "ar1").expect("urls");
        let archived = rows
            .iter()
            .find(|row| row.url == "https://a.test/static/old-bundle.js")
            .expect("archive row");
        assert_eq!(archived.source, "wayback-archive");
        assert_eq!(archived.kind, "js");
        assert_eq!(archived.status_code, 200);
    }

    #[test]
    fn a_missing_listing_is_a_warning_not_a_failure() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let outcome = run(
            &store,
            "ar1",
            "a.test",
            &std::collections::HashSet::new(),
            |_url, _headers| Ok((503, Vec::new())),
        );
        assert_eq!(outcome.bundles, 0);
        assert!(outcome
            .warnings
            .iter()
            .any(|warning| warning.contains("cdx")));
    }
}
