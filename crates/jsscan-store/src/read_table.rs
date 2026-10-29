//! Reads for tables whose rows have no Rust model type.
//!
//! `scan_module_exports` and `scan_source_names` are written by the Go stages and read
//! here as objects keyed by column name. The columns and the ORDER BY are copied from the
//! Go queries rather than inferred: `SELECT *` shipped `scan_id` and rowid order, which
//! differs from the Go server on every row while the envelope keys still match.
//!
//! `load_table` remains for a table nobody has queried yet; it is honest about being
//! untyped and unordered, and it is not on a route.

use anyhow::Result;
use rusqlite::types::ValueRef;
use serde_json::{Map, Value};

use crate::store::Store;

/// Every row of `table` for a scan, as objects keyed by column name.
///
/// `table` is a compile-time constant at every call site, never operator input; the
/// query is still built by formatting, so it must stay that way.
pub fn load_table(store: &Store, table: &str, scan_id: &str) -> Result<Vec<Value>> {
    let conn = store.read_db();
    let sql = format!("SELECT * FROM {table} WHERE scan_id=? ORDER BY rowid");
    let mut stmt = conn.prepare(&sql)?;
    let columns: Vec<String> = stmt.column_names().map(|name| name.to_string()).collect();

    let rows = stmt.query_map([scan_id], |row| {
        let mut object = Map::new();
        for (index, name) in columns.iter().enumerate() {
            let value = match row.get_ref(index)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(number) => Value::from(number),
                ValueRef::Real(number) => Value::from(number),
                ValueRef::Text(text) => Value::from(String::from_utf8_lossy(text).into_owned()),
                ValueRef::Blob(bytes) => Value::from(String::from_utf8_lossy(bytes).into_owned()),
            };
            object.insert(name.clone(), value);
        }
        Ok(Value::Object(object))
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Module exports for a scan, in Go's order and with Go's columns.
///
/// The column list is the contract here: `SELECT *` would ship `scan_id` and this route's
/// rows would differ from the Go server's on every row while the top-level keys still
/// matched.
pub fn load_module_exports(store: &Store, scan_id: &str) -> Result<Vec<Value>> {
    named_rows(
        store,
        "SELECT host, source_url, module_id, exported_symbol, ref_url
         FROM scan_module_exports WHERE scan_id=?1
         ORDER BY source_url, exported_symbol, ref_url",
        &[
            "host",
            "source_url",
            "module_id",
            "exported_symbol",
            "ref_url",
        ],
        scan_id,
    )
}

/// Source-map identifiers for a scan, ordered by map then name as Go reads them.
pub fn load_source_names(store: &Store, scan_id: &str) -> Result<Vec<Value>> {
    named_rows(
        store,
        "SELECT host, source_url, name
         FROM scan_source_names WHERE scan_id=?1 ORDER BY source_url, name",
        &["host", "source_url", "name"],
        scan_id,
    )
}

fn named_rows(store: &Store, sql: &str, columns: &[&str], scan_id: &str) -> Result<Vec<Value>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([scan_id], |row| {
        let mut object = Map::new();
        for (index, name) in columns.iter().enumerate() {
            let value = match row.get_ref(index)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(number) => Value::from(number),
                ValueRef::Real(number) => Value::from(number),
                ValueRef::Text(text) => Value::from(String::from_utf8_lossy(text).into_owned()),
                ValueRef::Blob(bytes) => Value::from(String::from_utf8_lossy(bytes).into_owned()),
            };
            object.insert((*name).to_string(), value);
        }
        Ok(Value::Object(object))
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
    use serde_json::json;

    #[test]
    fn a_fresh_scan_has_no_exports_or_source_names() {
        let path = std::env::temp_dir().join(format!("jsscan-tables-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("t1", &options).expect("create");

        assert!(load_module_exports(&store, "t1")
            .expect("exports")
            .is_empty());
        assert!(load_source_names(&store, "t1").expect("names").is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
