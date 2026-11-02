//! The URL scope summary, against a seeded store.
//!
//! The numbers here are the ones the scan page shows first, and the scenario is
//! built to exercise all three ways a URL can fall out of scope: a dead host, a
//! host on the operator's exclusion list, and an exact URL exclusion.
#![allow(clippy::expect_used)]

use jsscan_core::testtemp::TestDir;
use jsscan_store::{count_route_endpoints, load_url_exclusions, summarize_urls, Store};

fn seed(store: &Store) {
    {
        let conn = store.db();
        conn.execute(
            "INSERT INTO scans (id, domain, status, created_at, options_json)
             VALUES ('s1','example.com','done','2026-01-01T00:00:00Z','{}')",
            [],
        )
        .expect("scan");
        conn.execute(
            "INSERT INTO scan_hosts (scan_id, host, status) VALUES
             ('s1','h1.test','alive'), ('s1','h2.test','alive'), ('s1','dead.test','dead')",
            [],
        )
        .expect("hosts");
        conn.execute(
            "INSERT INTO scan_urls (scan_id, host, url, kind) VALUES
             ('s1','h1.test','https://h1.test/app.js','js'),
             ('s1','h1.test','/api/users','route'),
             ('s1','h2.test','/api/users','route'),
             ('s1','h2.test','https://h2.test/x','page'),
             ('s1','dead.test','https://dead.test/y','page')",
            [],
        )
        .expect("urls");
        conn.execute(
            "INSERT INTO scan_url_exclusions (scan_id, pattern) VALUES ('s1','https://h2.test/x')",
            [],
        )
        .expect("exclusions");
    }
}

#[test]
fn counts_scope_endpoints_and_rows() {
    let dir = TestDir::new();
    let store = Store::open(dir.db_path()).expect("open");
    seed(&store);

    // No operator exclusion beyond what is stored, which this call does not use.
    let stats = summarize_urls(&store, "s1", &[]).expect("summary");

    assert_eq!(stats.total, 5);
    assert_eq!(
        stats.excluded_count, 1,
        "only the dead host's URL is out of scope"
    );
    assert_eq!(stats.in_scope, 4);
    assert_eq!(stats.js_in_scope, 1);
    assert_eq!(
        stats.route_candidate_rows, 2,
        "the same endpoint read on two hosts is two rows"
    );
    assert_eq!(
        stats.route_candidates, 1,
        "and one endpoint: the number a reader quotes"
    );

    let (endpoints, rows) = count_route_endpoints(&store, "s1").expect("endpoints");
    assert_eq!((endpoints, rows), (1, 2));
}

#[test]
fn a_host_exclusion_removes_its_urls() {
    let dir = TestDir::new();
    let store = Store::open(dir.db_path()).expect("open");
    seed(&store);

    let stats = summarize_urls(&store, "s1", &["h2.test".to_string()]).expect("summary");
    assert_eq!(stats.excluded_count, 3, "the dead host plus both h2 URLs");
    assert_eq!(stats.in_scope, 2);
    assert_eq!(stats.route_candidate_rows, 1);
    assert_eq!(stats.route_candidates, 1);
}

#[test]
fn an_exact_url_exclusion_also_takes_its_host() {
    let dir = TestDir::new();
    let store = Store::open(dir.db_path()).expect("open");
    seed(&store);

    let stats =
        summarize_urls(&store, "s1", &["https://h1.test/app.js".to_string()]).expect("summary");
    assert_eq!(
        stats.excluded_count, 3,
        "the dead host, the exact URL, and the rest of h1 — a URL pattern contributes its host"
    );
    assert_eq!(stats.in_scope, 2);
    assert_eq!(stats.js_in_scope, 0);
    assert_eq!(stats.route_candidate_rows, 1);
}

#[test]
fn a_scan_with_no_urls_summarises_to_zero() {
    let dir = TestDir::new();
    let store = Store::open(dir.db_path()).expect("open");
    let stats = summarize_urls(&store, "missing", &[]).expect("summary");
    assert_eq!(stats, Default::default());
}

#[test]
fn url_exclusions_are_read_back() {
    let dir = TestDir::new();
    let store = Store::open(dir.db_path()).expect("open");
    seed(&store);

    let patterns = load_url_exclusions(&store, "s1").expect("exclusions");
    assert_eq!(patterns, vec!["https://h2.test/x"]);
}
