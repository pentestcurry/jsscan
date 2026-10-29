//! Reading collected evidence.
//!
//! Rows come back as JSON values rather than a model struct, because the Go side has no
//! single evidence type either — the `detail` column carries source-specific JSON
//! verbatim, and pretending a fixed struct describes it would invite readers to
//! deserialize it twice. **Debt:** a typed `EvidenceRow` would be better once the
//! evidence stage exists in Rust and knows what it actually stores.
//!
//! Ordering is the Go reader's: `source, host, kind, path, method, url, id` — grouped by
//! where the evidence came from, then ordered so a diff of two scans lines up.

use anyhow::Result;
use serde_json::json;

use crate::store::Store;

/// Every evidence row for a scan, in the Go reader's order.
pub fn load_evidence(store: &Store, scan_id: &str) -> Result<Vec<serde_json::Value>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT id, scan_id, source, host, kind, url, path, method, status_code, title,
                detail, verified, verify_status, note, fetched_at
         FROM scan_evidence WHERE scan_id=?
         ORDER BY source, host, kind, path, method, url, id",
    )?;

    let rows = stmt.query_map([scan_id], |row| {
        Ok(json!({
            "id": row.get::<_, i64>(0)?,
            "scan_id": row.get::<_, String>(1)?,
            "source": row.get::<_, String>(2)?,
            "host": row.get::<_, String>(3)?,
            "kind": row.get::<_, String>(4)?,
            "url": row.get::<_, String>(5)?,
            "path": row.get::<_, String>(6)?,
            "method": row.get::<_, String>(7)?,
            "status_code": row.get::<_, i64>(8)?,
            "title": row.get::<_, String>(9)?,
            "detail": row.get::<_, String>(10)?,
            "verified": row.get::<_, Option<i64>>(11)?,
            "verify_status": row.get::<_, i64>(12)?,
            "note": row.get::<_, String>(13)?,
            "fetched_at": row.get::<_, String>(14)?,
        }))
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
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

    #[test]
    fn evidence_rows_round_trip_and_keep_their_reader_order() {
        let (store, _path) = store("roundtrip");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("e2", &options).expect("create");

        let row = |source: &str, kind: &str| crate::write::EvidenceRow {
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
        };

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
}
