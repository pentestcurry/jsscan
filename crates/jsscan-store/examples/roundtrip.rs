//! Copy the writer-owned tables from one store into a fresh one, through the
//! real write path.
//!
//! This is the encoding gate for the write layer. `store-diff` proves two
//! databases agree; this proves that the Rust writer, given rows read out of a
//! store the Go binary wrote, produces those same rows again — booleans as
//! integers, `route-candidate` provenance, upsert counters and all.
//!
//! **Text is read lossily.** SQLite TEXT is bytes; Go strings are bytes and
//! accept anything, Rust's `String` is UTF-8. The live store holds one finding
//! and 75 secret contexts with a truncated multi-byte sequence (Go truncated a
//! JS snippet at a byte boundary), so a lossless read is impossible without
//! modelling every text column as `Vec<u8>`. Lossy is also what Go's own JSON
//! encoder does to those values on the API, so the read side already shows
//! U+FFFD; only the stored bytes differ, and only for rows written before this
//! port.
//!
//! `scan_secrets` is excluded from the copy: its insert does not carry
//! `occurrences` (the column defaults to 1 and only the conflict branch counts
//! repeats), so a copy of already-aggregated rows legitimately loses the count.
//! That is the Go writer's behaviour, not an encoding bug.
//!
//!   cargo run -q -p jsscan-store --example roundtrip -- source.db target.db
//!   cargo run -q -p jsscan-parity -- store-diff source.db target.db \
//!       --tables scan_urls,scan_params,scan_findings

use std::time::Duration;

use anyhow::Result;
use jsscan_core::model::{FindingRow, ParamRow, UrlRow};
use jsscan_store::{BatchWriter, Store};
use rusqlite::Row;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let source = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: roundtrip <source.db> <target.db>"))?;
    let target = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: roundtrip <source.db> <target.db>"))?;

    let src = Store::open(&source)?;
    let dst = Store::open(&target)?;

    let scan_ids = scan_ids(&src)?;
    let (mut urls, mut params, mut findings) = (0usize, 0usize, 0usize);

    for scan_id in &scan_ids {
        let rows = read_urls(&src, scan_id)?;
        let param_rows = read_params(&src, scan_id)?;
        let finding_rows = read_findings(&src, scan_id)?;
        if rows.is_empty() && param_rows.is_empty() && finding_rows.is_empty() {
            continue;
        }

        let mut writer =
            BatchWriter::new(dst.clone(), scan_id.clone(), 500, Duration::from_secs(1));
        for row in rows {
            writer.add_url(row)?;
            urls += 1;
        }
        for row in param_rows {
            writer.add_param(row)?;
            params += 1;
        }
        for row in finding_rows {
            writer.add_finding(row)?;
            findings += 1;
        }
        writer.close()?;
    }

    println!(
        "copied {urls} urls, {params} params, {findings} findings across {} scans",
        scan_ids.len()
    );
    Ok(())
}

/// SQLite TEXT is bytes. A truncated multi-byte sequence exists in the live
/// store, so every text column is read as bytes and converted lossily rather
/// than failing the whole query.
///
/// `ValueRef` rather than `Vec<u8>`: rusqlite's `Vec<u8>` conversion accepts
/// BLOB only, and these columns are declared TEXT.
fn text(row: &Row<'_>, index: usize) -> rusqlite::Result<String> {
    use rusqlite::types::ValueRef;
    Ok(match row.get_ref(index)? {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
            String::from_utf8_lossy(bytes).into_owned()
        }
        ValueRef::Null => String::new(),
        ValueRef::Integer(value) => value.to_string(),
        ValueRef::Real(value) => value.to_string(),
    })
}

fn scan_ids(store: &Store) -> Result<Vec<String>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT scan_id FROM scan_urls
         UNION SELECT scan_id FROM scan_params
         UNION SELECT scan_id FROM scan_findings
         ORDER BY 1",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn read_urls(store: &Store, scan_id: &str) -> Result<Vec<UrlRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT host, url, status_code, content_type, title, kind, source, discovered_from, found_in,
                method, candidate_type, unverified, body_hash, parent_url, ws_status
         FROM scan_urls WHERE scan_id=? ORDER BY host, url, kind",
    )?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(UrlRow {
            host: text(row, 0)?,
            url: text(row, 1)?,
            status_code: row.get(2)?,
            content_type: text(row, 3)?,
            title: text(row, 4)?,
            kind: text(row, 5)?,
            source: text(row, 6)?,
            discovered_from: text(row, 7)?,
            found_in: text(row, 8)?,
            method: text(row, 9)?,
            candidate_type: text(row, 10)?,
            unverified: row.get::<_, i64>(11)? != 0,
            body_hash: text(row, 12)?,
            parent_url: text(row, 13)?,
            ws_status: text(row, 14)?,
            ..UrlRow::default()
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn read_params(store: &Store, scan_id: &str) -> Result<Vec<ParamRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT host, param_name, source_url, param_type, http_method, endpoint, body_shape,
                content_type, bound, value_kind, occurrences
         FROM scan_params WHERE scan_id=? ORDER BY host, param_name, source_url, endpoint",
    )?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(ParamRow {
            scan_id: scan_id.to_string(),
            host: text(row, 0)?,
            param_name: text(row, 1)?,
            source_url: text(row, 2)?,
            param_type: text(row, 3)?,
            http_method: text(row, 4)?,
            endpoint: text(row, 5)?,
            body_shape: text(row, 6)?,
            content_type: text(row, 7)?,
            bound: row.get::<_, i64>(8)? != 0,
            value_kind: text(row, 9)?,
            occurrences: row.get(10)?,
            ..ParamRow::default()
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn read_findings(store: &Store, scan_id: &str) -> Result<Vec<FindingRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT kind, severity, score, host, url, param, evidence, detail
         FROM scan_findings WHERE scan_id=? ORDER BY kind, host, url, param, evidence",
    )?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(FindingRow {
            kind: text(row, 0)?,
            severity: text(row, 1)?,
            score: row.get(2)?,
            host: text(row, 3)?,
            url: text(row, 4)?,
            param: text(row, 5)?,
            evidence: text(row, 6)?,
            detail: text(row, 7)?,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
