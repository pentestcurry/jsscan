//! Scan lifecycle: create, transition, list, delete.
//!
//! Ported from `internal/platform/store_scans.go`. The delete path is the one
//! with a history: it used to hold a hand-written list of eight tables, and six
//! scan-owned tables were missing from it — `scan_params` the biggest — so
//! deleting a scan left its parameters, secrets, findings and source names
//! behind forever. The fix was a named list plus a test that reads the live
//! schema and fails when a table grows a `scan_id` column that the list does
//! not name. Both are ported.

use anyhow::{anyhow, Result};
use jsscan_core::model::{Event, Options, Scan, ScanListItem, Status};
use jsscan_core::timeutil::now_rfc3339_nano;
use rusqlite::{params, OptionalExtension};

use crate::store::Store;

/// Every table whose rows belong to exactly one scan. `DeleteScan` clears all
/// of them before removing the scan row itself.
///
/// `tests/write.rs` reads the live schema and fails when a table gains a
/// `scan_id` column that is missing here, so this list cannot silently fall
/// behind the schema the way it did for six tables.
pub const SCAN_SCOPED_TABLES: [&str; 14] = [
    "scan_names",
    "scan_hosts",
    "scan_exclusions",
    "scan_url_exclusions",
    "scan_urls",
    "scan_params",
    "scan_secrets",
    "scan_nuclei",
    "scan_authdiff",
    "scan_findings",
    "scan_evidence",
    "scan_module_exports",
    "scan_source_names",
    "scan_evidence_runs",
];

impl Store {
    /// Replace the options a scan carries. The URI page's crawl toggles call it
    /// so the worker reads the same flags the operator just chose.
    pub fn set_scan_options(&self, id: &str, options: &Options) -> Result<()> {
        let payload = serde_json::to_string(options)?;
        self.db().execute(
            "UPDATE scans SET options_json=?1 WHERE id=?2",
            params![payload, id],
        )?;
        Ok(())
    }

    /// Insert a new scan in `queued`, stamping the creation time.
    pub fn create_scan(&self, id: &str, options: &Options) -> Result<Scan> {
        let created_at = now_rfc3339_nano();
        let options_json = serde_json::to_string(options)?;
        self.db().execute(
            "INSERT INTO scans (id, domain, status, created_at, options_json) VALUES (?, ?, ?, ?, ?)",
            params![
                id,
                options.domain,
                Status::Queued.as_str(),
                created_at,
                options_json
            ],
        )?;

        Ok(Scan {
            id: id.to_string(),
            domain: options.domain.clone(),
            status: Status::Queued.as_str().to_string(),
            created_at,
            finished_at: None,
            options: options.clone(),
            warnings: Vec::new(),
            error: String::new(),
            stopped_stage: String::new(),
            progress: None,
            progress_at: String::new(),
        })
    }

    /// Move a scan to `status`. A terminal status stamps `finished_at`; any
    /// other status clears it, because a resumed scan is running again.
    pub fn set_status(&self, id: &str, status: Status, error: &str) -> Result<()> {
        let conn = self.db();
        if status.is_terminal() {
            conn.execute(
                "UPDATE scans SET status=?, error=?, finished_at=? WHERE id=?",
                params![status.as_str(), error, now_rfc3339_nano(), id],
            )?;
        } else {
            conn.execute(
                "UPDATE scans SET status=?, error=?, finished_at=NULL WHERE id=?",
                params![status.as_str(), error, id],
            )?;
        }
        Ok(())
    }

    /// The stage a stop interrupted, so resume knows where to continue.
    pub fn set_stopped_stage(&self, id: &str, stage: &str) -> Result<()> {
        self.db().execute(
            "UPDATE scans SET stopped_stage=? WHERE id=?",
            params![stage, id],
        )?;
        Ok(())
    }

    pub fn clear_stopped_stage(&self, id: &str) -> Result<()> {
        self.db()
            .execute("UPDATE scans SET stopped_stage='' WHERE id=?", [id])?;
        Ok(())
    }

    /// Non-fatal warnings. `None` is stored as `[]`, not `null`.
    pub fn set_warnings(&self, id: &str, warnings: Option<&[String]>) -> Result<()> {
        let json = match warnings {
            Some(list) => serde_json::to_string(list)?,
            None => "[]".to_string(),
        };
        self.db().execute(
            "UPDATE scans SET warnings_json=? WHERE id=?",
            params![json, id],
        )?;
        Ok(())
    }

    /// The stored warning list, so a stage can merge its own additions in
    /// (read, extend, `set_warnings`) instead of replacing the operator's.
    pub fn warnings(&self, id: &str) -> Result<Vec<String>> {
        let conn = self.db();
        let json: Option<String> = conn
            .query_row(
                "SELECT warnings_json FROM scans WHERE id=?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(json
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default())
    }

    /// Active scans run in memory, so a restart leaves their rows with no
    /// worker. Mark them `stopped` — the status Resume accepts — and remember
    /// the stage they were in. Crawl output and URLs are kept. `error` is a
    /// failed run, and Resume refuses it.
    pub fn recover_interrupted_scans(&self) -> Result<usize> {
        let changed = self.db().execute(
            "UPDATE scans
             SET stopped_stage=CASE
                   WHEN stopped_stage != '' THEN stopped_stage
                   WHEN status = 'queued' THEN 'enumerating'
                   ELSE status
                 END,
                 status='stopped',
                 error='interrupted by server restart',
                 finished_at=?1
             WHERE status IN ('queued','enumerating','probing','crawling')",
            params![now_rfc3339_nano()],
        )?;
        Ok(changed)
    }

    /// Persist the latest progress frame. `progress_at` records when it was
    /// written: a running scan whose snapshot stops moving is stalled, and the
    /// dashboard says so instead of painting a live bar for a wedged crawl.
    pub fn set_progress(&self, id: &str, progress: &Event) -> Result<()> {
        let json = serde_json::to_string(progress)?;
        self.db().execute(
            "UPDATE scans SET progress_json=?, progress_at=? WHERE id=?",
            params![json, now_rfc3339_nano(), id],
        )?;
        Ok(())
    }

    /// Recent scans, newest first, with name and alive counts.
    pub fn list_scans(&self) -> Result<Vec<ScanListItem>> {
        self.list_scans_filtered("")
    }

    /// Recent runs of one domain. The scan page's compare picker only ever wants
    /// same-domain runs.
    pub fn list_scans_by_domain(&self, domain: &str) -> Result<Vec<ScanListItem>> {
        self.list_scans_filtered(domain)
    }

    fn list_scans_filtered(&self, domain: &str) -> Result<Vec<ScanListItem>> {
        let where_clause = if domain.is_empty() {
            ""
        } else {
            " WHERE domain = ?"
        };
        // The two counts are grouped once over the page rather than run as a
        // correlated subquery per row (200 scans = 400 index walks). The CTE
        // limits the page first, and the IN (...) lets each grouped scan seek
        // only those ids.
        let sql = format!(
            r#"
WITH recent AS (
  SELECT id, domain, status, created_at, finished_at, error, options_json, progress_json, progress_at
  FROM scans{where_clause}
  ORDER BY created_at DESC
  LIMIT 200
)
SELECT r.id, r.domain, r.status, r.created_at, r.finished_at, r.error,
  COALESCE(n.c, 0), COALESCE(h.c, 0), COALESCE(r.options_json,''), COALESCE(r.progress_json,''),
  COALESCE(r.progress_at,'')
FROM recent r
LEFT JOIN (SELECT scan_id, COUNT(*) c FROM scan_names
           WHERE scan_id IN (SELECT id FROM recent) GROUP BY scan_id) n ON n.scan_id = r.id
LEFT JOIN (SELECT scan_id, COUNT(*) c FROM scan_hosts
           WHERE status='alive' AND scan_id IN (SELECT id FROM recent) GROUP BY scan_id) h ON h.scan_id = r.id
ORDER BY r.created_at DESC"#
        );

        let conn = self.read_db();
        let mut stmt = conn.prepare(&sql)?;
        let args: Vec<&str> = if domain.is_empty() {
            Vec::new()
        } else {
            vec![domain]
        };
        let mut rows = stmt.query(rusqlite::params_from_iter(args))?;

        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let status: String = row.get(2)?;
            let options_json: String = row.get(8)?;
            let progress_json: String = row.get(9)?;

            let (schedule_interval_min, schedule_paused) =
                match serde_json::from_str::<Options>(&options_json) {
                    Ok(options) => (options.schedule_interval_min, options.schedule_paused),
                    // Go ignores a parse failure and leaves the zero values; a
                    // scan whose options cannot be parsed still belongs in the
                    // history list.
                    Err(_) => (0, false),
                };
            let progress = if progress_json.is_empty() {
                None
            } else {
                serde_json::from_str::<Event>(&progress_json).ok()
            };

            out.push(ScanListItem {
                id: row.get(0)?,
                domain: row.get(1)?,
                status,
                created_at: row.get(3)?,
                finished_at: row.get(4)?,
                name_count: row.get(6)?,
                alive_count: row.get(7)?,
                error: row.get(5)?,
                schedule_interval_min,
                schedule_paused,
                progress,
                progress_at: row.get(10)?,
            });
        }
        Ok(out)
    }

    /// Whether the store knows this scan. The cheap existence check: the read
    /// paths that call it must not pay for a scan load just to answer 404.
    pub fn scan_exists(&self, id: &str) -> Result<bool> {
        let found: Option<i64> = self
            .read_db()
            .query_row("SELECT 1 FROM scans WHERE id=? LIMIT 1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(found.is_some())
    }
}

/// Persist the crawl summary from the rows that were actually stored. The older Go
/// runner wrote `crawl_json` at completion; without it a finished Rust scan has no
/// crawl counts even though `scan_urls` holds the rows.
pub fn save_crawl_summary(store: &Store, scan_id: &str, mode: &str) -> Result<()> {
    let conn = store.db();
    let mut counts: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    {
        let mut statement = conn.prepare(
            "SELECT lower(kind), COUNT(*) FROM scan_urls WHERE scan_id=?1 GROUP BY lower(kind)",
        )?;
        let mut rows = statement.query([scan_id])?;
        while let Some(row) = rows.next()? {
            counts.insert(row.get(0)?, row.get(1)?);
        }
    }
    let route_rows = counts.get("route").copied().unwrap_or(0);
    let route_distinct: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT url) FROM scan_urls WHERE scan_id=?1 AND lower(kind)='route'",
        [scan_id],
        |row| row.get(0),
    )?;
    let urls = counts.get("page").copied().unwrap_or(0)
        + counts.get("js").copied().unwrap_or(0)
        + counts.get("other").copied().unwrap_or(0);
    counts.insert("urls".to_string(), urls);
    counts.insert("route_rows".to_string(), route_rows);
    counts.insert("route".to_string(), route_distinct);
    let summary = serde_json::json!({
        "mode": mode,
        "counts": counts,
    });
    conn.execute(
        "UPDATE scans SET crawl_json=?1 WHERE id=?2",
        rusqlite::params![summary.to_string(), scan_id],
    )?;
    Ok(())
}

/// Remove everything the crawl produced for a scan, plus the crawl summary.
///
/// Ported from `ClearCrawl`. The URI exclusions and the secret rows go with the URLs: they
/// are derived from the crawl and would otherwise describe pages the scan no longer holds.
pub fn clear_crawl(store: &Store, scan_id: &str) -> Result<()> {
    let mut conn = store.db();
    let transaction = conn.transaction()?;
    for table in ["scan_urls", "scan_url_exclusions", "scan_secrets"] {
        transaction.execute(&format!("DELETE FROM {table} WHERE scan_id=?1"), [scan_id])?;
    }
    transaction.execute("UPDATE scans SET crawl_json='' WHERE id=?1", [scan_id])?;
    transaction.commit()?;
    Ok(())
}

/// A missing scan is an error, not a silent success: the caller is a delete
/// request, and answering `ok` for an id that was already gone hides a wrong id
/// from the person who typed it.
pub fn delete_scan(store: &Store, id: &str) -> Result<()> {
    let mut conn = store.db();

    let count: i64 = conn.query_row("SELECT COUNT(*) FROM scans WHERE id=?", [id], |row| {
        row.get(0)
    })?;
    if count == 0 {
        return Err(anyhow!("scan not found"));
    }

    let tx = conn.transaction()?;
    // Table names are compile-time constants, not user input.
    for table in SCAN_SCOPED_TABLES {
        tx.execute(&format!("DELETE FROM {table} WHERE scan_id=?"), [id])?;
    }
    tx.execute("DELETE FROM scans WHERE id=?", [id])?;
    tx.commit()?;
    Ok(())
}
