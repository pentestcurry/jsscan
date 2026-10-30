//! How reliable each enumeration source has been, from the scans that recorded it.
//!
//! Ported from `SourceReliability`. The dashboard uses this to un-check a source that has
//! failed every recent run; a row whose `enum_json` is unreadable (written before the field
//! existed) says nothing about its sources and is skipped rather than counted as a failure.

use std::collections::{HashMap, HashSet};

use crate::Store;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SourceReliabilityEntry {
    pub source: String,
    pub runs: i64,
    pub failed: i64,
}

pub fn source_reliability(
    store: &Store,
    limit: i64,
) -> rusqlite::Result<HashMap<String, SourceReliabilityEntry>> {
    let limit = if limit <= 0 { 20 } else { limit };
    let db = store.read_db();
    let mut statement = db.prepare(
        "SELECT enum_json FROM scans WHERE enum_json != '' AND enum_json != '{}'
         ORDER BY created_at DESC LIMIT ?1",
    )?;
    let rows = statement.query_map([limit], |row| row.get::<_, String>(0))?;

    let mut out: HashMap<String, SourceReliabilityEntry> = HashMap::new();
    for raw in rows {
        let raw = raw?;
        let Ok(document) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let mut failed: HashSet<String> = HashSet::new();
        if let Some(errors) = document
            .get("source_errors")
            .and_then(|value| value.as_array())
        {
            for error in errors {
                if let Some(source) = error.get("source").and_then(|value| value.as_str()) {
                    if !source.is_empty() {
                        failed.insert(source.to_string());
                    }
                }
            }
        }
        let mut ran: HashSet<String> = HashSet::new();
        if let Some(counts) = document
            .get("source_counts")
            .and_then(|value| value.as_object())
        {
            for source in counts.keys() {
                ran.insert(source.clone());
            }
        }
        ran.extend(failed.iter().cloned());
        for source in ran {
            let entry = out.entry(source.clone()).or_default();
            entry.source = source.clone();
            entry.runs += 1;
            if failed.contains(&source) {
                entry.failed += 1;
            }
        }
    }
    Ok(out)
}
