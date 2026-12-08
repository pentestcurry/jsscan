//! Passive signals: what a response's headers, cookies, WAF and body say.
//!
//! Ported from the `OnFindings` half of `internal/crawl/crawl.go`: every fetched response is
//! analysed without issuing another request, which is why this runs whether or not active
//! verification was asked for.
//!
//! Header findings are **per host, not per URL** — a missing HSTS header is a property of the
//! host, and one page per host is enough. The caller owns the seen map because the crawl can
//! visit several pages of the same host.

use std::collections::HashMap;
use std::time::Duration;

use jsscan_signals::{Finding, Headers};
use jsscan_store::Store;
use serde_json::json;

/// Analyse one response and store what it reveals. Returns the rows written.
pub fn store_signals(
    store: &Store,
    scan_id: &str,
    url: &str,
    headers: &jsscan_crawl::http1::Head,
    body: &[u8],
    seen: &mut HashMap<String, ()>,
) -> usize {
    let host = jsscan_signals::host_of(url);
    if host.is_empty() {
        return 0;
    }
    let pairs: Vec<(String, String)> = headers
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let block = Headers::from_pairs(pairs);

    let mut found = jsscan_signals::analyze_headers(&block, url);
    found.extend(jsscan_signals::analyze_cookies(&block, url));
    found.extend(jsscan_signals::fingerprint_waf(&block, &host));
    let text = String::from_utf8_lossy(body);
    found.extend(jsscan_signals::classify_leak(url, &text));
    found.extend(jsscan_signals::parse_openapi(url, body));
    found.extend(jsscan_signals::analyze_jwt(&text, url));

    let found = jsscan_signals::dedupe_host_findings(found, seen);
    if found.is_empty() {
        return 0;
    }
    let mut found: Vec<Finding> = found;
    jsscan_signals::score(&mut found);

    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut written = 0;
    for finding in found {
        let row = match serde_json::from_value::<jsscan_core::model::FindingRow>(json!({
            "kind": finding.kind,
            "severity": finding.severity,
            "score": finding.score,
            "host": finding.host,
            "url": finding.url,
            "param": finding.param,
            "evidence": finding.evidence,
            "detail": finding.detail,
        })) {
            Ok(row) => row,
            Err(_) => continue,
        };
        if writer.add_finding(row).is_ok() {
            written += 1;
        }
    }
    if writer.flush().is_err() {
        return 0;
    }
    written
}

/// Persist the pacer's first-403-after-200 reports as `waf` findings.
pub fn store_blocked_hosts(
    store: &Store,
    scan_id: &str,
    blocked: &[jsscan_crawl::pacing::BlockedHost],
) -> usize {
    if blocked.is_empty() {
        return 0;
    }
    let mut found: Vec<Finding> = blocked
        .iter()
        .map(|block| Finding {
            kind: "waf".to_string(),
            severity: "info".to_string(),
            score: 0,
            host: block.host.clone(),
            url: block.url.clone(),
            param: String::new(),
            evidence: format!(
                "HTTP 403 after {} request(s) that had answered 200",
                block.after_requests
            ),
            detail: "A host that had been answering stopped: the shape of a WAF or \
                     rate limit engaging rather than a dead host."
                .to_string(),
        })
        .collect();
    jsscan_signals::score(&mut found);

    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut written = 0;
    for finding in found {
        let row = match serde_json::from_value::<jsscan_core::model::FindingRow>(json!({
            "kind": finding.kind,
            "severity": finding.severity,
            "score": finding.score,
            "host": finding.host,
            "url": finding.url,
            "param": finding.param,
            "evidence": finding.evidence,
            "detail": finding.detail,
        })) {
            Ok(row) => row,
            Err(_) => continue,
        };
        if writer.add_finding(row).is_ok() {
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

    fn head(pairs: &[(&str, &str)]) -> jsscan_crawl::http1::Head {
        jsscan_crawl::http1::Head {
            status: 200,
            headers: pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        }
    }

    #[test]
    fn a_session_cookie_without_attributes_is_two_findings() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let seen = &mut HashMap::new();
        let written = store_signals(
            &store,
            "s1",
            "https://a.test/login",
            &head(&[("set-cookie", "jsessionid=abc123; Path=/")]),
            b"<html></html>",
            seen,
        );
        assert!(written >= 2, "missing Secure/HttpOnly and SameSite");
        let rows = jsscan_store::load_findings(&store, "s1").expect("read");
        assert!(rows.iter().any(|row| row.kind == "cookie"));
        assert!(rows.iter().all(|row| row.host == "a.test"));
    }

    #[test]
    fn a_host_header_finding_is_reported_once() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let seen = &mut HashMap::new();
        let headers = head(&[("server", "nginx")]);
        let first = store_signals(&store, "s1", "https://a.test/one", &headers, b"", seen);
        let second = store_signals(&store, "s1", "https://a.test/two", &headers, b"", seen);
        assert!(first > 0, "the first page reports the host's headers");
        assert_eq!(second, 0, "the second page of the same host adds nothing");
    }

    #[test]
    fn a_blocked_host_becomes_one_waf_finding() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let blocked = [jsscan_crawl::pacing::BlockedHost {
            host: "a.test".to_string(),
            url: "https://a.test/x".to_string(),
            after_requests: 3,
        }];
        assert_eq!(store_blocked_hosts(&store, "s1", &blocked), 1);
        let rows = jsscan_store::load_findings(&store, "s1").expect("read");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "waf");
        assert!(rows[0].evidence.contains("3 request(s)"), "{:?}", rows[0].evidence);
    }
}
