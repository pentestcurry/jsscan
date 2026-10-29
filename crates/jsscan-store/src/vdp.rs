//! Stored authorisation records (VDP).
//!
//! Ported from `internal/platform/store_vdp.go`. The record is the evidence of the
//! authorisation a scan was aimed by, so the JSON is kept byte-for-byte — never
//! summarised, never re-encoded. The list view carries the size instead of the body for
//! the same reason the scan shell carries counts: a list should not ship every document.

use anyhow::{anyhow, Result};
use rusqlite::OptionalExtension;

use crate::store::Store;
use crate::text::read_text;

/// The list-level view of one stored record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VdpRecordSummary {
    pub domain: String,
    /// RFC3339, as stored.
    pub fetched_at: String,
    pub verdict: String,
    /// `length(record_json)` in bytes.
    pub bytes: i64,
}

/// A stored record with its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredVdpRecord {
    pub record_json: Vec<u8>,
    pub verdict: String,
    pub fetched_at: String,
}

impl Store {
    /// Store one record under `domain`, replacing an earlier one.
    pub fn save_vdp_record(
        &self,
        domain: &str,
        verdict: &str,
        fetched_at: &str,
        record_json: &[u8],
    ) -> Result<()> {
        let conn = self.db();
        conn.execute(
            "INSERT INTO vdp_records (domain, fetched_at, verdict, record_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(domain) DO UPDATE SET
               fetched_at=excluded.fetched_at,
               verdict=excluded.verdict,
               record_json=excluded.record_json",
            rusqlite::params![domain, fetched_at, verdict, record_json],
        )?;
        Ok(())
    }

    /// The stored record for `domain`, or `None` when it was never looked up.
    ///
    /// "Never looked up" and "the database broke" are different answers, which is why
    /// this returns an option and not a default record.
    pub fn get_vdp_record(&self, domain: &str) -> Result<Option<StoredVdpRecord>> {
        let conn = self.read_db();
        let row = conn
            .query_row(
                "SELECT fetched_at, verdict, record_json FROM vdp_records WHERE domain = ?1",
                [domain],
                |row| {
                    // `record_json` is a TEXT column, and the record is evidence: take
                    // its bytes as stored rather than asking rusqlite for a BLOB.
                    let record_json = match row.get_ref(2)? {
                        rusqlite::types::ValueRef::Text(bytes)
                        | rusqlite::types::ValueRef::Blob(bytes) => bytes.to_vec(),
                        _ => Vec::new(),
                    };
                    Ok((read_text(row, 0)?, read_text(row, 1)?, record_json))
                },
            )
            .optional()?;
        Ok(
            row.map(|(fetched_at, verdict, record_json)| StoredVdpRecord {
                fetched_at,
                verdict,
                record_json,
            }),
        )
    }

    /// Every stored record, newest first, without bodies.
    pub fn list_vdp_records(&self) -> Result<Vec<VdpRecordSummary>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT domain, fetched_at, verdict, length(record_json)
             FROM vdp_records ORDER BY fetched_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(VdpRecordSummary {
                domain: read_text(row, 0)?,
                fetched_at: read_text(row, 1)?,
                verdict: read_text(row, 2)?,
                bytes: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

/// The Go getter distinguishes "no row" from a database error; this helper keeps the
/// same distinction available to callers that want a hard failure.
pub fn require_vdp_record(store: &Store, domain: &str) -> Result<StoredVdpRecord> {
    store
        .get_vdp_record(domain)?
        .ok_or_else(|| anyhow!("no authorisation record for {domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn open(dir: &TestDir) -> Store {
        Store::open(dir.db_path()).expect("open")
    }

    #[test]
    fn the_record_round_trips_byte_for_byte() {
        let dir = TestDir::new();
        let store = open(&dir);
        // Deliberately unusual whitespace and ordering: a store that re-encoded this
        // would still pass a JSON comparison, so the assertion is on the bytes.
        let body = br#"{ "policy": "avoid high volume",  "scope": {"out": ["uat.example.com"]} }"#;

        store
            .save_vdp_record("example.com", "own", "2026-10-29T10:00:00Z", body)
            .expect("save");

        let stored = store
            .get_vdp_record("example.com")
            .expect("get")
            .expect("found");
        assert_eq!(stored.record_json, body);
        assert_eq!(stored.verdict, "own");
        assert_eq!(stored.fetched_at, "2026-10-29T10:00:00Z");
    }

    #[test]
    fn an_unknown_domain_is_not_found_rather_than_empty() {
        let dir = TestDir::new();
        let store = open(&dir);
        assert!(store
            .get_vdp_record("nobody.example")
            .expect("get")
            .is_none());
    }

    #[test]
    fn saving_again_replaces_the_previous_generation() {
        let dir = TestDir::new();
        let store = open(&dir);
        store
            .save_vdp_record("example.com", "none", "2026-10-29T10:00:00Z", b"first")
            .expect("first");
        store
            .save_vdp_record("example.com", "platform", "2026-10-30T10:00:00Z", b"second")
            .expect("second");

        let stored = store
            .get_vdp_record("example.com")
            .expect("get")
            .expect("found");
        assert_eq!(stored.record_json, b"second");
        assert_eq!(stored.verdict, "platform", "the latest word wins");
    }

    #[test]
    fn the_list_carries_the_size_not_the_body() {
        let dir = TestDir::new();
        let store = open(&dir);
        store
            .save_vdp_record("a.example", "own", "2026-10-29T10:00:00Z", b"12345")
            .expect("a");
        store
            .save_vdp_record("b.example", "none", "2026-10-30T10:00:00Z", b"1234567")
            .expect("b");

        let rows = store.list_vdp_records().expect("list");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].domain, "b.example", "newest first");
        assert_eq!(rows[0].bytes, 7);
        assert_eq!(rows[1].bytes, 5);
    }
}
