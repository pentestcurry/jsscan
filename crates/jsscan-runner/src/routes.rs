//! Route candidates from a fetched JavaScript body.
//!
//! Ported from the route half of `internal/crawl`: `extractJSRoutes` feeds the same
//! `URLRecord` shape as the Next.js and hydration readers, and the runner stores those
//! records as unverified `route` rows. The verification queue later asks the server which
//! of them exist.
//!
//! **A candidate is not a finding.** Every row written here is `unverified`, which is why
//! the URI table can show them beside verified pages without claiming they answer.

use std::time::Duration;

use jsscan_store::Store;
use serde_json::json;

/// Extract and store route candidates from one body.
///
/// `scope` is the crawl's own host set: an absolute URL naming another host is a URL the
/// application mentions, not one of its routes, so extraction drops it.
pub fn store_routes(
    store: &Store,
    scan_id: &str,
    source_url: &str,
    body: &str,
    scope: &[String],
) -> usize {
    let host = jsscan_crawl::normalize::host_of(source_url);
    if host.is_empty() {
        return 0;
    }

    let mut candidates = jsscan_jsparse::walk::extract_routes(body, source_url, &host, scope);
    candidates.extend(jsscan_crawl::nextjs::extract_manifest_routes(
        body, source_url,
    ));
    for blob in jsscan_crawl::nextjs::extract_hydration_json(body) {
        candidates.extend(jsscan_crawl::nextjs::hydration_routes(&blob, source_url));
    }
    if candidates.is_empty() {
        return 0;
    }

    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut seen = std::collections::HashSet::new();
    let mut written = 0;
    for candidate in candidates {
        if !seen.insert((candidate.url.clone(), candidate.kind)) {
            continue;
        }
        let row = match serde_json::from_value::<jsscan_core::model::UrlRow>(json!({
            "host": candidate.host,
            "url": candidate.url,
            "kind": candidate.kind,
            "source": "js",
            "discovered_from": candidate.source,
            "method": candidate.method,
            "candidate_type": candidate.candidate_type,
            "unverified": candidate.unverified,
        })) {
            Ok(row) => row,
            Err(_) => continue,
        };
        if writer.add_url(row).is_ok() {
            written += 1;
        }
    }
    if writer.flush().is_err() {
        return 0;
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn store_with_scan(dir: &TestDir) -> Store {
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store
    }

    #[test]
    fn a_fetch_call_becomes_an_unverified_route_row() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let body = r#"fetch("/api/v1/orders");"#;
        let written = store_routes(&store, "s1", "https://a.test/app.js", body, &[]);
        assert_eq!(written, 1);

        let rows = jsscan_store::read_urls::load_urls(&store, "s1").expect("read");
        let row = rows
            .iter()
            .find(|row| row.url == "/api/v1/orders")
            .expect("route row");
        assert_eq!(row.kind, "route");
        assert!(row.unverified);
        assert_eq!(row.source, "js");
        assert_eq!(row.discovered_from, "https://a.test/app.js");
    }

    #[test]
    fn a_cross_host_absolute_url_is_not_a_route_of_this_application() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let body = r#"fetch("https://payments.other.test/charge");"#;
        let written = store_routes(&store, "s1", "https://a.test/app.js", body, &[]);
        assert_eq!(written, 0);
    }

    #[test]
    fn a_next_manifest_yields_routes_through_the_same_writer() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let body =
            r#"self.__BUILD_MANIFEST={"/dashboard":["static/chunks/pages/dashboard-1.js"]};"#;
        let written = store_routes(
            &store,
            "s1",
            "https://a.test/_next/static/chunks/main.js",
            body,
            &[],
        );
        assert!(written >= 1);
        let rows = jsscan_store::read_urls::load_urls(&store, "s1").expect("read");
        assert!(rows.iter().any(|row| row.url == "/dashboard"));
    }
}
