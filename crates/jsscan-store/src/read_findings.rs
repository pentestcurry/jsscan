//! Reading findings back.
//!
//! The Go reader orders by `score DESC, kind, url` — score first because findings are
//! read by a human deciding what to look at next, and alphabetical order would put a
//! low-score informational row above a high-score one for no reason but spelling.

use anyhow::Result;
use jsscan_core::model::FindingRow;

use crate::store::Store;

/// Every finding for a scan, highest score first.
pub fn load_findings(store: &Store, scan_id: &str) -> Result<Vec<FindingRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT kind, severity, score, host, url, param, evidence, detail
         FROM scan_findings WHERE scan_id=? ORDER BY score DESC, kind, url",
    )?;

    let rows = stmt.query_map([scan_id], |row| {
        // Built through serde so a column added to the row later cannot silently take
        // a wrong default here.
        let value = serde_json::json!({
            "kind": row.get::<_, String>(0)?,
            "severity": row.get::<_, String>(1)?,
            "score": row.get::<_, i64>(2)?,
            "host": row.get::<_, String>(3)?,
            "url": row.get::<_, String>(4)?,
            "param": row.get::<_, String>(5)?,
            "evidence": row.get::<_, String>(6)?,
            "detail": row.get::<_, String>(7)?,
        });
        serde_json::from_value::<FindingRow>(value)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    })?;

    // The closure must speak rusqlite's error type; the function speaks anyhow's.
    let mut findings = Vec::new();
    for row in rows {
        findings.push(row?);
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;
    use serde_json::json;

    fn store(tag: &str) -> (Store, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("jsscan-findings-{tag}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        (Store::open(&path).expect("open"), path)
    }

    #[test]
    fn findings_come_back_highest_score_first() {
        let (store, path) = store("order");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("f2", &options).expect("create");

        let writer = crate::BatchWriter::new(store.clone(), "f2", 0, std::time::Duration::ZERO);
        for (kind, score) in [("low", 3), ("high", 90)] {
            let row: FindingRow = serde_json::from_value(json!({
                "kind": kind,
                "severity": "info",
                "score": score,
                "host": "a.test",
                "url": "https://a.test/x",
                "param": "",
                "evidence": "",
                "detail": "",
            }))
            .expect("row");
            writer.add_finding(row).expect("add");
        }
        writer.flush().expect("flush");

        let rows = load_findings(&store, "f2").expect("load");
        assert_eq!(rows.len(), 2, "both findings are stored");

        // Compare through serde: the struct's field names are the model's business.
        let scores: Vec<i64> = rows
            .iter()
            .map(|row| {
                serde_json::to_value(row).expect("json")["score"]
                    .as_i64()
                    .unwrap_or(0)
            })
            .collect();
        assert_eq!(
            scores,
            vec![90, 3],
            "the score decides the order, not the kind"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_fresh_scan_has_no_findings() {
        let (store, path) = store("empty");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("f1", &options).expect("create");
        assert!(load_findings(&store, "f1").expect("load").is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
