//! Reading collected evidence.
//!
//! Ported from `internal/platform/store_evidence.go`. Two readers with different jobs:
//! a paged, filtered list that never ships a raw 300 KB spec unless the caller asks
//! (`?detail=1`), and a cheap roll-up that never loads detail at all.
//!
//! Rows are JSON values rather than a model struct, because the Go side has no single
//! evidence type either — the `detail` column carries source-specific JSON verbatim, and
//! pretending a fixed struct describes it would invite readers to deserialize it twice.
//!
//! Ordering is the Go reader's: `source, host, kind, path, method, url, id` — grouped by
//! where the evidence came from, then ordered so a diff of two scans lines up.

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::types::Value as SqlValue;
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::store::Store;
use crate::text::read_text;

/// Every evidence row for a scan, in the Go reader's order, with its detail.
pub fn load_evidence(store: &Store, scan_id: &str) -> Result<Vec<Value>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT id, scan_id, source, host, kind, url, path, method, status_code, title,
                detail, verified, verify_status, note, fetched_at
         FROM scan_evidence WHERE scan_id=?
         ORDER BY source, host, kind, path, method, url, id",
    )?;

    let rows = stmt.query_map([scan_id], |row| Ok(evidence_row(row, true)))?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Bounds one evidence read. `include_detail` is off by default so a list never ships a
/// raw spec; `only_unverified` is the verifier's queue.
#[derive(Debug, Clone, Default)]
pub struct EvidenceFilter {
    pub source: String,
    pub host: String,
    pub kind: String,
    pub query: String,
    pub limit: i64,
    pub offset: i64,
    pub include_detail: bool,
    pub only_unverified: bool,
}

/// One page plus the total matching the same filters.
pub fn get_evidence(
    store: &Store,
    scan_id: &str,
    filter: &EvidenceFilter,
) -> Result<(Vec<Value>, i64)> {
    let mut where_parts = vec!["scan_id = ?".to_string()];
    let mut values = vec![SqlValue::Text(scan_id.to_string())];

    for (column, raw) in [
        ("source", &filter.source),
        ("host", &filter.host),
        ("kind", &filter.kind),
    ] {
        let value = raw.trim();
        if !value.is_empty() {
            where_parts.push(format!("{column} = ?"));
            values.push(SqlValue::Text(value.to_string()));
        }
    }
    let query = filter.query.trim();
    if !query.is_empty() {
        where_parts.push("(url LIKE ? OR path LIKE ? OR title LIKE ? OR host LIKE ?)".to_string());
        let pattern = format!("%{query}%");
        for _ in 0..4 {
            values.push(SqlValue::Text(pattern.clone()));
        }
    }
    if filter.only_unverified {
        where_parts.push("verified IS NULL".to_string());
    }
    let clause = where_parts.join(" AND ");

    let limit = if filter.limit <= 0 {
        200
    } else {
        filter.limit.min(1000)
    };
    let offset = filter.offset.max(0);

    let conn = store.read_db();
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM scan_evidence WHERE {clause}"),
        rusqlite::params_from_iter(values.iter()),
        |row| row.get(0),
    )?;

    // The detail column is only selected when asked for: a list read must not carry the
    // raw spec of every row.
    let detail_expr = if filter.include_detail {
        "detail"
    } else {
        "''"
    };
    let sql = format!(
        "SELECT id, scan_id, source, host, kind, url, path, method, status_code, title,
                {detail_expr}, verified, verify_status, note, fetched_at
         FROM scan_evidence WHERE {clause}
         ORDER BY source, host, kind, path, method, url, id
         LIMIT ? OFFSET ?"
    );
    values.push(SqlValue::Integer(limit));
    values.push(SqlValue::Integer(offset));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |row| {
        Ok(evidence_row(row, filter.include_detail))
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok((out, total))
}

/// The roll-up for the Evidence tab and the tools list.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EvidenceSummary {
    pub total: i64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub by_source: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub by_kind: BTreeMap<String, i64>,
    pub verified: i64,
    pub unverified: i64,
    pub pending: i64,
    pub specs: i64,
    pub paths: i64,
    pub historical: i64,
    pub unique_specs: i64,
    pub unique_paths: i64,
    pub unique_operations: i64,
    pub duplicate_operations: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub collected_at: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub collection_runs: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub last_run_rows: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub last_run_hosts: i64,
}

/// One evidence collection attempt.
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceRun {
    pub collected_at: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    pub rows_found: i64,
    pub hosts: i64,
}

/// The cheap roll-up. It never loads detail.
pub fn get_evidence_summary(store: &Store, scan_id: &str) -> Result<EvidenceSummary> {
    let mut summary = EvidenceSummary::default();

    {
        let conn = store.read_db();
        let mut stmt = conn.prepare(
            "SELECT source, kind, COUNT(*),
               COALESCE(SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN verified = 0 THEN 1 ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN verified IS NULL THEN 1 ELSE 0 END), 0)
             FROM scan_evidence WHERE scan_id = ?
             GROUP BY source, kind",
        )?;
        let rows = stmt.query_map([scan_id], |row| {
            Ok((
                read_text(row, 0)?,
                read_text(row, 1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;

        for row in rows {
            let (source, kind, count, verified, unverified, pending) = row?;
            summary.total += count;
            *summary.by_source.entry(source).or_insert(0) += count;
            *summary.by_kind.entry(kind).or_insert(0) += count;
            summary.verified += verified;
            summary.unverified += unverified;
            summary.pending += pending;
        }
    }

    summary.specs = summary.by_kind.get("spec").copied().unwrap_or(0);
    summary.paths = summary.by_kind.get("path").copied().unwrap_or(0);
    summary.historical = summary.by_source.get("wayback").copied().unwrap_or(0);

    let distinct = store.read_db().query_row(
        "SELECT COUNT(DISTINCT path), COUNT(DISTINCT method || ' ' || path)
         FROM scan_evidence WHERE scan_id = ? AND kind = 'path'",
        [scan_id],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    summary.unique_paths = distinct.0;
    summary.unique_operations = distinct.1;
    summary.unique_specs = store.read_db().query_row(
        "SELECT COUNT(DISTINCT detail) FROM scan_evidence WHERE scan_id = ? AND kind = 'spec'",
        [scan_id],
        |row| row.get(0),
    )?;
    if summary.paths >= summary.unique_operations {
        summary.duplicate_operations = summary.paths - summary.unique_operations;
    }

    // The collection history is what separates "never collected" from "collected and
    // found nothing".
    if let Ok(runs) = evidence_runs(store, scan_id) {
        if let Some(last) = runs.first() {
            summary.collection_runs = runs.len() as i64;
            summary.collected_at = last.collected_at.clone();
            summary.last_run_rows = last.rows_found;
            summary.last_run_hosts = last.hosts;
        }
    }

    Ok(summary)
}

/// The collection runs for a scan, newest first.
pub fn evidence_runs(store: &Store, scan_id: &str) -> Result<Vec<EvidenceRun>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT collected_at, sources_json, rows_found, hosts
         FROM scan_evidence_runs WHERE scan_id=? ORDER BY id DESC",
    )?;
    let rows = stmt.query_map([scan_id], |row| {
        let sources = read_text(row, 1)?;
        Ok(EvidenceRun {
            collected_at: read_text(row, 0)?,
            sources: serde_json::from_str(&sources).unwrap_or_default(),
            rows_found: row.get(2)?,
            hosts: row.get(3)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// One row as Go's `EvidenceRow` marshals it: empty optional fields are omitted, and the
/// detail is empty unless the caller asked for it.
fn evidence_row(row: &rusqlite::Row<'_>, include_detail: bool) -> Value {
    let mut object = Map::new();
    object.insert("id".into(), json!(row.get::<_, i64>(0).unwrap_or(0)));
    insert_non_empty(
        &mut object,
        "scan_id",
        read_text(row, 1).unwrap_or_default(),
    );
    insert_non_empty(&mut object, "source", read_text(row, 2).unwrap_or_default());
    insert_non_empty(&mut object, "host", read_text(row, 3).unwrap_or_default());
    insert_non_empty(&mut object, "kind", read_text(row, 4).unwrap_or_default());
    insert_non_empty(&mut object, "url", read_text(row, 5).unwrap_or_default());
    insert_non_empty(&mut object, "path", read_text(row, 6).unwrap_or_default());
    insert_non_empty(&mut object, "method", read_text(row, 7).unwrap_or_default());
    let status_code = row.get::<_, i64>(8).unwrap_or(0);
    if status_code != 0 {
        object.insert("status_code".into(), json!(status_code));
    }
    insert_non_empty(&mut object, "title", read_text(row, 9).unwrap_or_default());
    if include_detail {
        insert_non_empty(
            &mut object,
            "detail",
            read_text(row, 10).unwrap_or_default(),
        );
    }
    if let Ok(Some(verified)) = row.get::<_, Option<i64>>(11) {
        object.insert("verified".into(), json!(verified != 0));
    }
    let verify_status = row.get::<_, i64>(12).unwrap_or(0);
    if verify_status != 0 {
        object.insert("verify_status".into(), json!(verify_status));
    }
    insert_non_empty(&mut object, "note", read_text(row, 13).unwrap_or_default());
    let fetched_at = read_text(row, 14).unwrap_or_default();
    object.insert(
        "fetched_at".into(),
        json!(if fetched_at.is_empty() {
            "0001-01-01T00:00:00Z"
        } else {
            &fetched_at
        }),
    );
    Value::Object(object)
}

fn insert_non_empty(object: &mut Map<String, Value>, key: &str, value: String) {
    if !value.is_empty() {
        object.insert(key.into(), Value::String(value));
    }
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;

    fn store(tag: &str) -> (Store, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("jsscan-evidence-{tag}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        (Store::open(&path).expect("open"), path)
    }

    fn row(source: &str, kind: &str) -> crate::write::EvidenceRow {
        crate::write::EvidenceRow {
            source: source.to_string(),
            host: "a.test".to_string(),
            kind: kind.to_string(),
            url: format!("https://a.test/{source}"),
            path: format!("/{source}"),
            method: "GET".to_string(),
            status_code: 200,
            title: "t".to_string(),
            detail: "{}".to_string(),
            note: String::new(),
            fetched_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn evidence_rows_round_trip_and_keep_their_reader_order() {
        let (store, _path) = store("roundtrip");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("e2", &options).expect("create");

        // Written in the opposite order to the reader's ORDER BY.
        let rows = vec![row("openapi", "path"), row("certspotter", "host")];
        crate::write::insert_evidence(&store, "e2", &rows).expect("insert");

        let loaded = load_evidence(&store, "e2").expect("load");
        assert_eq!(loaded.len(), 2, "both rows are stored");
        assert_eq!(
            loaded[0]["source"], "certspotter",
            "the reader's ORDER BY source decides, not the insert order"
        );
        assert_eq!(loaded[1]["source"], "openapi");
        assert_eq!(loaded[0]["path"], "/certspotter");
    }

    #[test]
    fn the_same_evidence_twice_is_not_an_error() {
        let (store, path) = store("dedupe");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("e3", &options).expect("create");

        let row = crate::write::EvidenceRow {
            source: "openapi".to_string(),
            host: "a.test".to_string(),
            kind: "spec".to_string(),
            url: "https://a.test/openapi.json".to_string(),
            path: String::new(),
            method: String::new(),
            status_code: 200,
            title: "API".to_string(),
            detail: "{}".to_string(),
            note: String::new(),
            fetched_at: "2026-01-01T00:00:00Z".to_string(),
        };

        crate::write::insert_evidence(&store, "e3", std::slice::from_ref(&row)).expect("first");
        crate::write::insert_evidence(&store, "e3", std::slice::from_ref(&row)).expect("second");

        assert_eq!(
            load_evidence(&store, "e3").expect("load").len(),
            1,
            "collecting the same spec twice is the same evidence"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_fresh_scan_has_no_evidence() {
        let (store, path) = store("empty");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("e1", &options).expect("create");
        assert!(load_evidence(&store, "e1").expect("load").is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_filter_pages_and_counts_without_shipping_detail() {
        let (store, path) = store("filter");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("e4", &options).expect("create");
        crate::write::insert_evidence(
            &store,
            "e4",
            &[
                row("openapi", "spec"),
                row("openapi", "path"),
                row("wayback", "url"),
            ],
        )
        .expect("insert");

        let (rows, total) = get_evidence(
            &store,
            "e4",
            &EvidenceFilter {
                source: "openapi".into(),
                limit: 1,
                ..EvidenceFilter::default()
            },
        )
        .expect("read");
        assert_eq!(total, 2, "the total counts the filter, not the page");
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0].get("detail").is_none(),
            "detail is omitted unless asked for"
        );

        let (rows, _) = get_evidence(
            &store,
            "e4",
            &EvidenceFilter {
                source: "openapi".into(),
                include_detail: true,
                ..EvidenceFilter::default()
            },
        )
        .expect("read");
        assert_eq!(rows[0]["detail"], "{}");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_summary_rolls_up_sources_kinds_and_uniques() {
        let (store, path) = store("summary");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("e5", &options).expect("create");
        crate::write::insert_evidence(
            &store,
            "e5",
            &[
                row("openapi", "spec"),
                row("openapi", "path"),
                row("wayback", "url"),
            ],
        )
        .expect("insert");

        let summary = get_evidence_summary(&store, "e5").expect("summary");
        assert_eq!(summary.total, 3);
        assert_eq!(summary.by_source.get("openapi"), Some(&2));
        assert_eq!(summary.specs, 1);
        assert_eq!(summary.paths, 1);
        assert_eq!(summary.historical, 1);
        assert_eq!(summary.pending, 3, "nothing has been verified yet");
        assert_eq!(summary.unique_specs, 1);

        let _ = std::fs::remove_file(&path);
    }
}
