//! The Phase 1 contract: the Rust store must be the same database as the Go one.
//!
//! These tests pin the shape (tables, indexes, primary keys) and the migration
//! behaviour (idempotent, and rebuilding legacy tables without losing rows).
//! The final proof is external and lives in `docs/RUST_PORT.md`: `sqlite3
//! .schema` of a Go-created store diffed against a Rust-migrated copy.
#![allow(clippy::expect_used)]

use jsscan_core::testtemp::TestDir;
use jsscan_store::Store;
use rusqlite::Connection;

fn open(path: &std::path::Path) -> Store {
    Store::open(path).expect("open store")
}

fn names(store: &Store, kind: &str) -> Vec<String> {
    let conn = store.read_db();
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .expect("prepare");
    let rows = stmt
        .query_map([kind], |row| row.get::<_, String>(0))
        .expect("query");
    let mut out = Vec::new();
    for row in rows {
        out.push(row.expect("row"));
    }
    out
}

fn primary_key_columns(store: &Store, table: &str) -> Vec<String> {
    let conn = store.read_db();
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")
        .expect("prepare");
    let rows = stmt
        .query_map([table], |row| row.get::<_, String>(0))
        .expect("query");
    let mut out = Vec::new();
    for row in rows {
        out.push(row.expect("row"));
    }
    out
}

fn column_names(store: &Store, table: &str) -> Vec<String> {
    let conn = store.read_db();
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
        .expect("prepare");
    let rows = stmt
        .query_map([table], |row| row.get::<_, String>(0))
        .expect("query");
    let mut out = Vec::new();
    for row in rows {
        out.push(row.expect("row"));
    }
    out
}

fn schema_dump(store: &Store) -> String {
    let conn = store.read_db();
    let mut stmt = conn
        .prepare("SELECT type, name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name")
        .expect("prepare");
    let rows = stmt
        .query_map([], |row| {
            Ok(format!(
                "{} {} {}",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?
            ))
        })
        .expect("query");
    let mut out = String::new();
    for row in rows {
        out.push_str(&row.expect("row"));
        out.push('\n');
    }
    out
}

#[test]
fn creates_every_table() {
    let dir = TestDir::new();
    let store = open(&dir.db_path());

    let tables = names(&store, "table");
    let expected = [
        "agent_events",
        "engagement_assistant_runs",
        "engagement_audit_events",
        "engagement_checks",
        "engagement_findings",
        "engagement_hypotheses",
        "engagements",
        "hypothesis_cache",
        "net_hosts",
        "net_ports",
        "net_runs",
        "scan_authdiff",
        "scan_evidence",
        "scan_evidence_runs",
        "scan_exclusions",
        "scan_findings",
        "scan_hosts",
        "scan_module_exports",
        "scan_names",
        "scan_nuclei",
        "scan_params",
        "scan_secrets",
        "scan_source_names",
        "scan_url_exclusions",
        "scan_urls",
        "scans",
        "vdp_records",
    ];
    assert_eq!(tables, expected);
}

#[test]
fn creates_every_index() {
    let dir = TestDir::new();
    let store = open(&dir.db_path());

    let indexes = names(&store, "index");
    for expected in [
        "idx_net_hosts_run",
        "idx_net_runs_created",
        "idx_scan_evidence_runs_scan",
        "idx_scan_evidence_scan",
        "idx_scan_evidence_unverified",
        "idx_scan_exclusions_scan_lowerhost",
        "idx_scan_findings_scan_id",
        "idx_scan_hosts_scan_lowerhost",
        "idx_scan_nuclei_scan_id",
        "idx_scan_params_scan_id",
        "idx_scan_secrets_policy",
        "idx_scan_secrets_scan_id",
        "idx_scan_source_names_scan",
        "idx_scan_urls_host_url",
        "idx_scan_urls_scan_lowerkind_url",
        "idx_scans_created",
    ] {
        assert!(
            indexes.iter().any(|name| name == expected),
            "missing index {expected}; have {indexes:?}"
        );
    }
}

#[test]
fn migration_is_idempotent() {
    let dir = TestDir::new();
    let path = dir.db_path();

    let first = {
        let store = open(&path);
        schema_dump(&store)
    };
    let second = {
        let store = open(&path);
        schema_dump(&store)
    };
    assert_eq!(first, second, "a second open must not change the schema");
}

#[test]
fn primary_keys_carry_the_columns_they_were_rebuilt_for() {
    let dir = TestDir::new();
    let store = open(&dir.db_path());

    assert_eq!(
        primary_key_columns(&store, "scan_params"),
        ["scan_id", "host", "param_name", "source_url", "endpoint"],
        "a parameter belongs to an endpoint, not only to a script"
    );
    assert_eq!(
        primary_key_columns(&store, "scan_urls"),
        ["scan_id", "host", "url", "kind"]
    );
    assert_eq!(
        primary_key_columns(&store, "scan_secrets"),
        ["scan_id", "type", "value"],
        "one row per value, with an occurrence count"
    );
    assert_eq!(
        primary_key_columns(&store, "scan_module_exports"),
        [
            "scan_id",
            "host",
            "source_url",
            "module_id",
            "exported_symbol",
            "ref_url"
        ]
    );
}

#[test]
fn stored_sql_keeps_its_inline_comments() {
    // SQLite stores the original CREATE text. If the port reformatted it, every
    // `.schema` comparison against a Go store would differ for cosmetic reasons.
    let dir = TestDir::new();
    let store = open(&dir.db_path());
    let conn = store.read_db();
    let sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'scan_hosts'",
            [],
            |row| row.get(0),
        )
        .expect("scan_hosts sql");
    assert!(
        sql.contains("-- null / 0 / 1"),
        "the inline comment must survive into sqlite_master.sql:\n{sql}"
    );
}

#[test]
fn legacy_secret_table_is_rekeyed_and_counted() {
    let dir = TestDir::new();
    let path = dir.db_path();

    {
        let conn = Connection::open(&path).expect("raw open");
        conn.execute_batch(
            r#"
CREATE TABLE scan_secrets (
  scan_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
  context TEXT NOT NULL DEFAULT '', source_url TEXT NOT NULL DEFAULT '',
  line_number INTEGER NOT NULL DEFAULT 0, severity TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, type, value, source_url)
);
INSERT INTO scan_secrets (scan_id, type, value, source_url)
  VALUES ('s1', 'openai_api_key', 'sk-live', 'https://a.test/app.js');
INSERT INTO scan_secrets (scan_id, type, value, source_url)
  VALUES ('s1', 'openai_api_key', 'sk-live', 'https://a.test/vendor.js');
"#,
        )
        .expect("legacy schema");
    }

    let store = open(&path);
    let conn = store.read_db();

    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM scan_secrets", [], |row| row.get(0))
        .expect("count");
    assert_eq!(rows, 1, "the same value found twice is one row");

    let (occurrences, source): (i64, String) = conn
        .query_row(
            "SELECT occurrences, source_url FROM scan_secrets",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("row");
    assert_eq!(
        occurrences, 2,
        "the first occurrence is kept, the rest counted"
    );
    assert_eq!(source, "https://a.test/app.js");

    assert_eq!(
        primary_key_columns(&store, "scan_secrets"),
        ["scan_id", "type", "value"]
    );
}

#[test]
fn legacy_url_table_keeps_rows_and_gains_the_new_columns() {
    let dir = TestDir::new();
    let path = dir.db_path();

    {
        let conn = Connection::open(&path).expect("raw open");
        conn.execute_batch(
            r#"
CREATE TABLE scan_urls (
  scan_id TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0, content_type TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, url)
);
INSERT INTO scan_urls (scan_id, host, url, status_code, kind, source)
  VALUES ('s1', 'a.test', 'https://a.test/app.js', 200, 'js', 'seed');
"#,
        )
        .expect("legacy schema");
    }

    let store = open(&path);
    let conn = store.read_db();

    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM scan_urls", [], |row| row.get(0))
        .expect("count");
    assert_eq!(rows, 1, "the rebuild must not drop rows");

    assert_eq!(
        primary_key_columns(&store, "scan_urls"),
        ["scan_id", "host", "url", "kind"]
    );

    let ws_status: String = conn
        .query_row("SELECT ws_status FROM scan_urls", [], |row| row.get(0))
        .expect("ws_status");
    assert_eq!(ws_status, "");
}

#[test]
fn legacy_url_rebuild_drops_columns_added_in_the_same_pass() {
    // Pinned Go behaviour, not a preference. The order in migrate() is:
    // ALTERs add body_hash/parent_url/discovered_from/found_in, the source split
    // writes them, then migrateURLRows rebuilds the table from a fixed column
    // list that does not include any of the four. So a legacy store comes out of
    // its first Rust (or Go) mount *without* those columns; the next mount
    // re-adds them and re-derives the split from `source`.
    //
    // The port reproduces this. "Fixing" it here would make the Rust schema
    // differ from the Go one for exactly the stores that matter, and the
    // difference would be invisible to the `.schema` gate because it only shows
    // up between migration passes.
    let dir = TestDir::new();
    let path = dir.db_path();

    {
        let conn = Connection::open(&path).expect("raw open");
        conn.execute_batch(
            r#"
CREATE TABLE scan_urls (
  scan_id TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0, content_type TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, url)
);
INSERT INTO scan_urls (scan_id, host, url, kind, source)
  VALUES ('s1', 'a.test', 'https://a.test/api/x', 'route', 'https://a.test/app.js');
"#,
        )
        .expect("legacy schema");
    }

    let first = open(&path);
    let columns = column_names(&first, "scan_urls");
    for dropped in ["body_hash", "parent_url", "discovered_from", "found_in"] {
        assert!(
            !columns.contains(&dropped.to_string()),
            "{dropped} must be missing after the first rebuild; have {columns:?}"
        );
    }
    drop(first);

    let second = open(&path);
    let columns = column_names(&second, "scan_urls");
    for re_added in ["body_hash", "parent_url", "discovered_from", "found_in"] {
        assert!(
            columns.contains(&re_added.to_string()),
            "{re_added} must come back on the next open; have {columns:?}"
        );
    }
    let discovered_from: String = second
        .read_db()
        .query_row("SELECT discovered_from FROM scan_urls", [], |row| {
            row.get(0)
        })
        .expect("discovered_from");
    assert_eq!(
        discovered_from, "route-candidate",
        "the second mount re-derives the split from source, so the loss above is \
         one mount deep rather than permanent"
    );
}
