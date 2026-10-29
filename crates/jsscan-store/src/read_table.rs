//! Honest, generic reads for tables whose rows have no model type yet.
//!
//! `scan_module_exports` and `scan_source_names` exist in the schema and are written by
//! the Go stages, but nothing in Rust has needed their shape. Rather than invent a
//! struct per table (and get it subtly wrong), this reads the columns the table has and
//! names them in the JSON — the response matches the database by construction.
//!
//! **Debt:** no ordering beyond `rowid`, and no typing beyond SQLite's. Both are fine
//! for a dashboard table that sorts client-side and wrong for anything that diffs
//! across scans; `read_authdiff`/`read_findings` exist precisely because those two
//! needed a stated order.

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

/// Module exports for a scan.
pub fn load_module_exports(store: &Store, scan_id: &str) -> Result<Vec<Value>> {
    load_table(store, "scan_module_exports", scan_id)
}

/// Source names for a scan.
pub fn load_source_names(store: &Store, scan_id: &str) -> Result<Vec<Value>> {
    load_table(store, "scan_source_names", scan_id)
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
