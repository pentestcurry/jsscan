//! Reading auth-diff results.
//!
//! One row per (host, method, url) that was requested twice — once authenticated, once
//! not. The verdict is the whole point: `auth_status` and `unauth_status` say what each
//! side returned, and the verdict says whether that difference is exposure.
//!
//! Ordered by `host, url, method`, the same order the crawl visits in, so two scans of
//! the same host diff line by line.

use anyhow::Result;
use serde_json::json;

use crate::store::Store;

/// Every auth-diff row for a scan.
pub fn load_authdiff(store: &Store, scan_id: &str) -> Result<Vec<serde_json::Value>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT host, url, method, auth_status, unauth_status, verdict, note, second_id
         FROM scan_authdiff WHERE scan_id=? ORDER BY host, url",
    )?;

    let rows = stmt.query_map([scan_id], |row| {
        let note: String = row.get(6)?;
        let second_id: String = row.get(7)?;
        let mut value = json!({
            "host": row.get::<_, String>(0)?,
            "url": row.get::<_, String>(1)?,
            "method": row.get::<_, String>(2)?,
            "auth_status": row.get::<_, i64>(3)?,
            "unauth_status": row.get::<_, i64>(4)?,
            "verdict": row.get::<_, String>(5)?,
        });
        // Go's row tags are omitempty; an absent field and an empty one are
        // different JSON shapes, and the parity gate compares them.
        if let Some(object) = value.as_object_mut() {
            if !note.is_empty() {
                object.insert("note".to_string(), json!(note));
            }
            if !second_id.is_empty() {
                object.insert("second_id".to_string(), json!(second_id));
            }
        }
        Ok(value)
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

    #[test]
    fn authdiff_rows_round_trip_through_the_reader() {
        let path = std::env::temp_dir().join(format!("jsscan-ad-write-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("ad2", &options).expect("create");

        let rows = vec![crate::write::AuthDiffRow {
            host: "a.test".to_string(),
            url: "https://a.test/api/x".to_string(),
            method: "GET".to_string(),
            auth_status: 200,
            unauth_status: 403,
            verdict: "auth_walls".to_string(),
            note: "unauthenticated requests are refused (403)".to_string(),
            second_id: "unauthenticated".to_string(),
        }];
        crate::write::insert_authdiff(&store, "ad2", &rows).expect("insert");
        // Twice: the same skeleton is the same comparison.
        crate::write::insert_authdiff(&store, "ad2", &rows).expect("insert again");

        let loaded = load_authdiff(&store, "ad2").expect("load");
        assert_eq!(loaded.len(), 1, "replaying one skeleton twice is one row");
        assert_eq!(loaded[0]["verdict"], "auth_walls");
        assert_eq!(loaded[0]["auth_status"], 200);
        assert_eq!(loaded[0]["unauth_status"], 403);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_fresh_scan_has_no_authdiff_rows() {
        let path = std::env::temp_dir().join(format!("jsscan-authdiff-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("ad1", &options).expect("create");

        assert!(load_authdiff(&store, "ad1").expect("load").is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
