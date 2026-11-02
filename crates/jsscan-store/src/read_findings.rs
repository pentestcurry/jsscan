//! Reading findings back.
//!
//! The Go reader orders by `score DESC, kind, url` — score first because findings are
//! read by a human deciding what to look at next, and alphabetical order would put a
//! low-score informational row above a high-score one for no reason but spelling.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use jsscan_core::model::FindingRow;
use serde::Serialize;

use crate::store::Store;

/// Kinds that express a host-level fact, so one row per host is enough.
const COLLAPSED_KINDS: [&str; 4] = ["header", "cookie", "jwt", "waf"];

/// The blast-radius floor for the estate rollup: the same finding on two hosts is a
/// coincidence, on three it is a pattern.
pub const ROLLUP_MIN_HOSTS: usize = 3;

/// One host-level pattern aggregated across hosts — the estate view of the findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingRollup {
    pub kind: String,
    pub severity: String,
    pub score: i64,
    pub evidence: String,
    pub detail: String,
    pub hosts: Vec<String>,
    pub urls: i64,
}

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

/// The findings and the estate rollup, read once.
///
/// The Go reader returns the collapsed rows and computes the rollup from the raw ones —
/// collapsing first would under-count a pattern that appears on three hosts but only once
/// per host after the URL duplication is removed, so the two views must come from the same
/// raw read.
pub fn load_findings_with_rollup(
    store: &Store,
    scan_id: &str,
) -> Result<(Vec<FindingRow>, Vec<FindingRollup>)> {
    let raw = load_findings(store, scan_id)?;
    let collapsed = collapse_findings(&raw);
    let rollup = rollup_findings(&raw);
    Ok((collapsed, rollup))
}

/// Reduce per-URL duplication for kinds that state a host-level fact.
///
/// A missing security header is recorded once per crawled URL but is identical for every
/// page on that host; keeping one row per (kind, host, param, evidence) and annotating it
/// with the URL count removes the noise without losing the signal. Kinds outside the set
/// pass through unchanged because their URL is part of the evidence.
pub fn collapse_findings(rows: &[FindingRow]) -> Vec<FindingRow> {
    let mut index: HashMap<(String, String, String, String), usize> = HashMap::new();
    let mut counts: HashMap<(String, String, String, String), usize> = HashMap::new();
    let mut out: Vec<FindingRow> = Vec::with_capacity(rows.len());

    for row in rows {
        if !COLLAPSED_KINDS.contains(&row.kind.as_str()) {
            out.push(row.clone());
            continue;
        }
        let key = (
            row.kind.clone(),
            row.host.clone(),
            row.param.clone(),
            row.evidence.clone(),
        );
        *counts.entry(key.clone()).or_insert(0) += 1;
        if let std::collections::hash_map::Entry::Vacant(entry) = index.entry(key) {
            entry.insert(out.len());
            out.push(row.clone());
        }
    }

    for (key, position) in index {
        if let Some(count) = counts.get(&key) {
            if *count > 1 {
                out[position]
                    .detail
                    .push_str(&format!(" (seen across {count} URLs)"));
            }
        }
    }
    out
}

/// Aggregate raw rows into estate-wide patterns, ordered by blast radius then score.
///
/// Delta rows are the change feed, not an estate pattern, so they are skipped even when
/// the same value recurs.
#[allow(clippy::expect_used)]
pub fn rollup_findings(rows: &[FindingRow]) -> Vec<FindingRollup> {
    struct Agg {
        kind: String,
        severity: String,
        score: i64,
        evidence: String,
        detail: String,
        hosts: HashSet<String>,
        urls: HashSet<String>,
    }

    let mut groups: HashMap<(String, String), Agg> = HashMap::new();
    let mut order: Vec<(String, String)> = Vec::new();

    for row in rows {
        if row.kind == "delta" {
            continue;
        }
        let key = (row.kind.clone(), row.evidence.clone());
        if !groups.contains_key(&key) {
            order.push(key.clone());
            groups.insert(
                key.clone(),
                Agg {
                    kind: row.kind.clone(),
                    severity: row.severity.clone(),
                    score: row.score,
                    evidence: row.evidence.clone(),
                    detail: row.detail.clone(),
                    hosts: HashSet::new(),
                    urls: HashSet::new(),
                },
            );
        }
        let Some(group) = groups.get_mut(&key) else {
            continue;
        };
        if !row.host.is_empty() {
            group.hosts.insert(row.host.clone());
        }
        if !row.url.is_empty() {
            group.urls.insert(row.url.clone());
        }
    }

    let mut out = Vec::new();
    for key in order {
        let group = groups
            .remove(&key)
            .expect("every ordered key was inserted above");
        if group.hosts.len() < ROLLUP_MIN_HOSTS {
            continue;
        }
        let mut hosts: Vec<String> = group.hosts.into_iter().collect();
        hosts.sort();
        out.push(FindingRollup {
            kind: group.kind,
            severity: group.severity,
            score: group.score,
            evidence: group.evidence,
            detail: group.detail,
            hosts,
            urls: group.urls.len() as i64,
        });
    }

    // The Go sort is stable on an insertion-ordered slice; Rust's sort is stable too, so
    // equal keys keep the reading order of the rows.
    out.sort_by(|left, right| {
        right
            .hosts
            .len()
            .cmp(&left.hosts.len())
            .then(right.score.cmp(&left.score))
    });
    out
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
