//! The write path: scan lifecycle, the delete cascade, and the batch writer.
//!
//! The cascade and the buffer semantics are the two things in this store that
//! have already caused real data loss once. Both are pinned here, including the
//! schema-derived check that the cascade list cannot fall behind the schema.
#![allow(clippy::expect_used)]

use std::time::Duration;

use jsscan_core::model::{Event, FindingRow, Options, ParamRow, SecretRow, Status, UrlRow};
use jsscan_core::testtemp::TestDir;
use jsscan_store::{delete_scan, BatchWriter, Store, SCAN_SCOPED_TABLES};
use rusqlite::Connection;

fn open(dir: &TestDir) -> Store {
    Store::open(dir.db_path()).expect("open store")
}

fn create(store: &Store, id: &str) {
    let options = Options {
        domain: "example.com".to_string(),
        ..Options::default()
    };
    store.create_scan(id, &options).expect("create scan");
}

fn seed_scan_row(conn: &Connection, table: &str, scan_id: &str) {
    // The minimal non-default columns for each scan-scoped table. Kind is
    // "other" where the URL table needs a unique key.
    let sql = match table {
        "scan_names" => format!(
            "INSERT INTO scan_names (scan_id, name, sources_json) VALUES ('{scan_id}', 'a.example.com', '[]')"
        ),
        "scan_hosts" => format!(
            "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('{scan_id}', 'a.example.com', 'alive')"
        ),
        "scan_exclusions" => format!(
            "INSERT INTO scan_exclusions (scan_id, host) VALUES ('{scan_id}', 'x.example.com')"
        ),
        "scan_url_exclusions" => format!(
            "INSERT INTO scan_url_exclusions (scan_id, pattern) VALUES ('{scan_id}', '/private')"
        ),
        "scan_urls" => format!(
            "INSERT INTO scan_urls (scan_id, host, url, kind) VALUES ('{scan_id}', 'a.example.com', 'https://a.example.com/app.js', 'js')"
        ),
        "scan_params" => format!(
            "INSERT INTO scan_params (scan_id, host, param_name) VALUES ('{scan_id}', 'a.example.com', 'id')"
        ),
        "scan_secrets" => format!(
            "INSERT INTO scan_secrets (scan_id, type, value) VALUES ('{scan_id}', 'openai_api_key', 'sk-live')"
        ),
        "scan_nuclei" => format!(
            "INSERT INTO scan_nuclei (scan_id, template_id, host) VALUES ('{scan_id}', 'tpl', 'a.example.com')"
        ),
        "scan_authdiff" => format!(
            "INSERT INTO scan_authdiff (scan_id, host, url) VALUES ('{scan_id}', 'a.example.com', 'https://a.example.com/api')"
        ),
        "scan_findings" => format!(
            "INSERT INTO scan_findings (scan_id, kind, evidence) VALUES ('{scan_id}', 'headers', 'e')"
        ),
        "scan_evidence" => format!(
            "INSERT INTO scan_evidence (scan_id, source, kind, fetched_at) VALUES ('{scan_id}', 'wayback', 'url', '2026-01-01T00:00:00Z')"
        ),
        "scan_module_exports" => format!(
            "INSERT INTO scan_module_exports (scan_id, host, source_url, module_id, exported_symbol) VALUES ('{scan_id}', 'a.example.com', 'https://a.example.com/app.js', 'm1', 'sym')"
        ),
        "scan_source_names" => format!(
            "INSERT INTO scan_source_names (scan_id, host, source_url, name) VALUES ('{scan_id}', 'a.example.com', 'https://a.example.com/app.js', 'originalName')"
        ),
        "scan_evidence_runs" => format!(
            "INSERT INTO scan_evidence_runs (scan_id, collected_at) VALUES ('{scan_id}', '2026-01-01T00:00:00Z')"
        ),
        other => panic!("no seed for {other}"),
    };
    conn.execute(&sql, []).expect("seed row");
}

#[test]
fn create_scan_starts_queued_with_an_rfc3339_timestamp() {
    let dir = TestDir::new();
    let store = open(&dir);

    let options = Options {
        domain: "example.com".to_string(),
        ..Options::default()
    };
    let scan = store.create_scan("s1", &options).expect("create");

    assert_eq!(scan.status, "queued");
    assert_eq!(scan.domain, "example.com");
    assert!(
        scan.created_at.ends_with('Z') && scan.created_at.contains('T'),
        "{:?}",
        scan.created_at
    );
    assert!(scan.finished_at.is_none());
    assert!(store.scan_exists("s1").expect("exists"));
    assert!(!store.scan_exists("nope").expect("exists"));
}

#[test]
fn a_terminal_status_stamps_finished_at_and_a_running_one_clears_it() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    store.set_status("s1", Status::Done, "").expect("done");
    let finished: Option<String> = store
        .read_db()
        .query_row("SELECT finished_at FROM scans WHERE id='s1'", [], |row| {
            row.get(0)
        })
        .expect("read");
    assert!(
        finished.is_some(),
        "a terminal status must stamp finished_at"
    );

    // Resume: the scan is running again, so it must not look finished.
    store
        .set_status("s1", Status::Crawling, "")
        .expect("crawling");
    let finished: Option<String> = store
        .read_db()
        .query_row("SELECT finished_at FROM scans WHERE id='s1'", [], |row| {
            row.get(0)
        })
        .expect("read");
    assert!(finished.is_none(), "a running scan has no finished_at");

    store
        .set_status("s1", Status::Error, "boom")
        .expect("error");
    let (status, error): (String, String) = store
        .read_db()
        .query_row("SELECT status, error FROM scans WHERE id='s1'", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("read");
    assert_eq!(status, "error");
    assert_eq!(error, "boom");
}

#[test]
fn progress_is_stored_with_its_own_timestamp() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    store
        .set_progress(
            "s1",
            &Event {
                stage: "crawling".to_string(),
                pct: 42,
                message: "crawling".to_string(),
                ..Event::default()
            },
        )
        .expect("progress");

    let (json, at): (String, String) = store
        .read_db()
        .query_row(
            "SELECT progress_json, progress_at FROM scans WHERE id='s1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read");
    assert!(json.contains("\"pct\":42"), "{json}");
    assert!(!at.is_empty(), "progress_at must be stamped");
}

#[test]
fn every_table_with_a_scan_id_is_in_the_cascade() {
    // The pin that caught six missing tables. It reads the schema, not the
    // list, so a new scan-owned table fails here instead of leaking rows
    // forever.
    let dir = TestDir::new();
    let store = open(&dir);

    let conn = store.read_db();
    let mut stmt = conn
        .prepare(
            "SELECT m.name FROM sqlite_master m
             JOIN pragma_table_info(m.name) p
             WHERE m.type = 'table' AND p.name = 'scan_id'
             ORDER BY m.name",
        )
        .expect("prepare");
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .expect("query");

    let mut scanned = Vec::new();
    for row in rows {
        scanned.push(row.expect("row"));
    }

    assert!(
        !scanned.is_empty(),
        "the schema must have scan-scoped tables"
    );
    for table in &scanned {
        assert!(
            SCAN_SCOPED_TABLES.contains(&table.as_str()),
            "{table} has a scan_id column but is not in SCAN_SCOPED_TABLES — \
             deleting a scan would leak its rows"
        );
    }
}

#[test]
fn delete_scan_removes_every_scan_scoped_table() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");
    create(&store, "s2");

    {
        let conn = store.db();
        for table in SCAN_SCOPED_TABLES {
            seed_scan_row(&conn, table, "s1");
            seed_scan_row(&conn, table, "s2");
        }
    }

    delete_scan(&store, "s1").expect("delete");

    let conn = store.read_db();
    for table in SCAN_SCOPED_TABLES {
        let left: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE scan_id='s1'"),
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(left, 0, "{table} still has rows for the deleted scan");

        let other: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE scan_id='s2'"),
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(other, 1, "{table} lost the other scan's rows");
    }

    let scans: i64 = conn
        .query_row("SELECT COUNT(*) FROM scans WHERE id='s1'", [], |row| {
            row.get(0)
        })
        .expect("count");
    assert_eq!(scans, 0);
}

#[test]
fn delete_scan_refuses_an_unknown_id() {
    let dir = TestDir::new();
    let store = open(&dir);
    let err = delete_scan(&store, "nope").expect_err("must fail");
    assert!(err.to_string().contains("scan not found"), "{err}");
}

#[test]
fn list_scans_counts_names_and_alive_hosts_and_keeps_the_schedule() {
    let dir = TestDir::new();
    let store = open(&dir);

    let options = Options {
        domain: "example.com".to_string(),
        schedule_interval_min: 60,
        schedule_paused: true,
        ..Options::default()
    };
    store.create_scan("s1", &options).expect("create");

    {
        let conn = store.db();
        conn.execute(
            "INSERT INTO scan_names (scan_id, name, sources_json) VALUES ('s1','a.example.com','[]'), ('s1','b.example.com','[]')",
            [],
        )
        .expect("names");
        conn.execute(
            "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('s1','a.example.com','alive'), ('s1','b.example.com','dead')",
            [],
        )
        .expect("hosts");
    }

    let items = store.list_scans().expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name_count, 2);
    assert_eq!(
        items[0].alive_count, 1,
        "only alive hosts count towards alive_count"
    );
    assert_eq!(
        items[0].schedule_interval_min, 60,
        "the monitor interval is lifted out of options_json"
    );
    assert!(items[0].schedule_paused);

    let none = store.list_scans_by_domain("other.test").expect("list");
    assert!(none.is_empty());
}

#[test]
fn batch_writer_flushes_when_the_buffer_is_full() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    let writer = BatchWriter::new(store.clone(), "s1", 2, Duration::from_secs(30));
    writer
        .add_url(UrlRow {
            host: "a.example.com".to_string(),
            url: "https://a.example.com/1".to_string(),
            kind: "page".to_string(),
            ..UrlRow::default()
        })
        .expect("add");
    assert_eq!(
        store
            .read_db()
            .query_row("SELECT COUNT(*) FROM scan_urls", [], |r| r.get::<_, i64>(0))
            .expect("count"),
        0,
        "one row must stay buffered"
    );

    writer
        .add_url(UrlRow {
            host: "a.example.com".to_string(),
            url: "https://a.example.com/2".to_string(),
            kind: "page".to_string(),
            ..UrlRow::default()
        })
        .expect("add");

    assert_eq!(
        store
            .read_db()
            .query_row("SELECT COUNT(*) FROM scan_urls", [], |r| r.get::<_, i64>(0))
            .expect("count"),
        2,
        "reaching the batch size flushes both rows"
    );
}

#[test]
fn batch_writer_close_flushes_before_closing() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    let mut writer = BatchWriter::new(store.clone(), "s1", 100, Duration::from_secs(30));
    writer
        .add_secret(SecretRow {
            r#type: "openai_api_key".to_string(),
            value: "sk-live".to_string(),
            severity: "high".to_string(),
            description: "test".to_string(),
            source_url: "https://a.example.com/app.js".to_string(),
            ..SecretRow::default()
        })
        .expect("add");
    assert_eq!(writer.pending(), 1);

    writer.close().expect("close");

    assert_eq!(writer.pending(), 0);
    assert_eq!(
        store
            .read_db()
            .query_row("SELECT COUNT(*) FROM scan_secrets", [], |r| r
                .get::<_, i64>(0))
            .expect("count"),
        1,
        "close must persist what was still buffered"
    );
}

#[test]
fn route_rows_land_in_the_url_table() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    let mut writer = BatchWriter::new(store.clone(), "s1", 100, Duration::from_secs(30));
    writer
        .add_url(UrlRow {
            host: "a.example.com".to_string(),
            url: "https://a.example.com/api/users/:id".to_string(),
            kind: "route".to_string(),
            method: "GET".to_string(),
            source: "https://a.example.com/app.js".to_string(),
            ..UrlRow::default()
        })
        .expect("add");
    writer.close().expect("close");

    let conn = store.read_db();
    let (kind, discovered_from, found_in): (String, String, String) = conn
        .query_row(
            "SELECT kind, discovered_from, found_in FROM scan_urls",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("row");
    assert_eq!(kind, "route");
    assert_eq!(
        discovered_from, "route-candidate",
        "a source that is an absolute URL is the file the route was read from"
    );
    assert_eq!(found_in, "https://a.example.com/app.js");
}

#[test]
fn a_repeated_param_keeps_the_higher_occurrence_and_takes_the_bound_flag() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    let mut writer = BatchWriter::new(store.clone(), "s1", 100, Duration::from_secs(30));
    writer
        .add_param(ParamRow {
            host: "a.example.com".to_string(),
            param_name: "id".to_string(),
            param_type: "query".to_string(),
            endpoint: "/users/:id".to_string(),
            occurrences: 3,
            bound: false,
            ..ParamRow::default()
        })
        .expect("add");
    writer
        .add_param(ParamRow {
            host: "a.example.com".to_string(),
            param_name: "id".to_string(),
            param_type: "query".to_string(),
            endpoint: "/users/:id".to_string(),
            occurrences: 1,
            bound: true,
            value_kind: "int".to_string(),
            ..ParamRow::default()
        })
        .expect("add");
    writer.close().expect("close");

    let (occurrences, bound, value_kind): (i64, i64, String) = store
        .read_db()
        .query_row(
            "SELECT occurrences, bound, value_kind FROM scan_params",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("row");
    assert_eq!(
        occurrences, 3,
        "a second sighting never lowers the occurrence count"
    );
    assert_eq!(bound, 1, "the later row's bound flag wins");
    assert_eq!(value_kind, "int");
}

#[test]
fn a_repeated_secret_increments_its_occurrence_count() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    let mut writer = BatchWriter::new(store.clone(), "s1", 100, Duration::from_secs(30));
    for file in ["a.js", "b.js", "c.js"] {
        writer
            .add_secret(SecretRow {
                r#type: "openai_api_key".to_string(),
                value: "sk-live".to_string(),
                severity: "high".to_string(),
                description: "test".to_string(),
                source_url: format!("https://a.example.com/{file}"),
                ..SecretRow::default()
            })
            .expect("add");
    }
    writer.close().expect("close");

    let (rows, occurrences): (i64, i64) = store
        .read_db()
        .query_row(
            "SELECT COUNT(*), MAX(occurrences) FROM scan_secrets",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("row");
    assert_eq!(rows, 1, "one row per value");
    assert_eq!(occurrences, 3, "three sightings, one row");
}

#[test]
fn findings_and_params_share_one_flush() {
    let dir = TestDir::new();
    let store = open(&dir);
    create(&store, "s1");

    let mut writer = BatchWriter::new(store.clone(), "s1", 100, Duration::from_secs(30));
    writer
        .add_finding(FindingRow {
            kind: "headers".to_string(),
            severity: "medium".to_string(),
            score: 40,
            host: "a.example.com".to_string(),
            evidence: "missing CSP".to_string(),
            detail: "no content-security-policy".to_string(),
            ..FindingRow::default()
        })
        .expect("add");
    writer
        .add_param(ParamRow {
            host: "a.example.com".to_string(),
            param_name: "q".to_string(),
            param_type: "query".to_string(),
            ..ParamRow::default()
        })
        .expect("add");
    writer.close().expect("close");

    let conn = store.read_db();
    let findings: i64 = conn
        .query_row("SELECT COUNT(*) FROM scan_findings", [], |r| r.get(0))
        .expect("count");
    let params: i64 = conn
        .query_row("SELECT COUNT(*) FROM scan_params", [], |r| r.get(0))
        .expect("count");
    assert_eq!((findings, params), (1, 1));
}

#[test]
fn domain_count_tracks_cross_scan_repeats() {
    let dir = TestDir::new();
    let store = open(&dir);

    let value = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z".to_string();
    for id in ["dc-scan-1", "dc-scan-2", "dc-scan-3"] {
        create(&store, id);
        let mut writer = BatchWriter::new(store.clone(), id, 100, Duration::from_secs(30));
        writer
            .add_secret(SecretRow {
                r#type: "high_entropy_string".to_string(),
                value: value.clone(),
                severity: "low".to_string(),
                ..SecretRow::default()
            })
            .expect("add");
        writer.close().expect("close");
    }

    for id in ["dc-scan-1", "dc-scan-2", "dc-scan-3"] {
        let count: i64 = store
            .read_db()
            .query_row(
                "SELECT domain_count FROM scan_secrets WHERE scan_id = ?1",
                [id],
                |row| row.get(0),
            )
            .expect("domain_count");
        assert_eq!(
            count, 3,
            "scan {id}: every row reports the cross-scan count"
        );
    }
}

#[test]
fn domain_count_leaves_typed_detectors_at_zero() {
    let dir = TestDir::new();
    let store = open(&dir);

    for id in ["dc-typed-1", "dc-typed-2"] {
        create(&store, id);
        let mut writer = BatchWriter::new(store.clone(), id, 100, Duration::from_secs(30));
        writer
            .add_secret(SecretRow {
                r#type: "github_token".to_string(),
                value: "ghp_abcdefghijklmnopqrstuvwxyz0123456789".to_string(),
                severity: "critical".to_string(),
                ..SecretRow::default()
            })
            .expect("add");
        writer.close().expect("close");
    }

    let count: i64 = store
        .read_db()
        .query_row(
            "SELECT domain_count FROM scan_secrets WHERE scan_id = 'dc-typed-1'",
            [],
            |row| row.get(0),
        )
        .expect("domain_count");
    assert_eq!(count, 0, "typed detectors are never repeat-counted");
}

#[test]
fn domain_count_tracks_credential_in_url() {
    let dir = TestDir::new();
    let store = open(&dir);

    let value = "https://app.example.com/cb?state=x7Kp2mQ9vR4tY8uI1oP3aS6dF0gH".to_string();
    for id in ["ciu-scan-1", "ciu-scan-2", "ciu-scan-3"] {
        create(&store, id);
        let mut writer = BatchWriter::new(store.clone(), id, 100, Duration::from_secs(30));
        writer
            .add_secret(SecretRow {
                r#type: "credential_in_url".to_string(),
                value: value.clone(),
                severity: "medium".to_string(),
                ..SecretRow::default()
            })
            .expect("add");
        writer.close().expect("close");
    }

    for id in ["ciu-scan-1", "ciu-scan-2", "ciu-scan-3"] {
        let count: i64 = store
            .read_db()
            .query_row(
                "SELECT domain_count FROM scan_secrets WHERE scan_id = ?1",
                [id],
                |row| row.get(0),
            )
            .expect("domain_count");
        assert_eq!(
            count, 3,
            "scan {id}: every credential_in_url row reports the cross-scan count"
        );
    }
}
