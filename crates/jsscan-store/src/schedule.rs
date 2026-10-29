//! Scan scheduling and the captured crawl frontier.
//!
//! Ported from `internal/platform/store_scans.go` and `store_utils.go`. Two facts drive
//! the shape. `options_json` is the source of truth for a run, so changing a monitor
//! rewrites that one column and leaves every other option exactly as stored. And the
//! frontier is the pending work a stopped crawl captured: without it a resume restarts
//! from the host seeds and re-fetches everything already seen.

use anyhow::{anyhow, Result};
use jsscan_core::model::Options;
use jsscan_crawl::frontier::FrontierItem;
use rusqlite::OptionalExtension;

use crate::store::Store;

/// What a stopped run may persist. The pending queue is the work a resume continues
/// with; 50k URLs is far beyond a real frontier and keeps the column from becoming a
/// second copy of the URL table.
pub const MAX_CRAWL_FRONTIER_ITEMS: usize = 50_000;

impl Store {
    /// Stamp when the scheduler last started a child scan.
    pub fn set_scheduled_at(&self, id: &str, when: &str) -> Result<()> {
        let conn = self.db();
        conn.execute(
            "UPDATE scans SET scheduled_at=?1 WHERE id=?2",
            rusqlite::params![when, id],
        )?;
        Ok(())
    }

    /// Rewrite a scan's monitoring settings in place.
    ///
    /// A terminal scan has no other way to be re-scheduled: `options_json` is the source
    /// of truth, so the monitor is edited there instead of recreating the scan and
    /// losing its findings. Every other field is preserved.
    pub fn set_scan_schedule(
        &self,
        id: &str,
        interval_min: u32,
        paused: bool,
        webhook_url: &str,
    ) -> Result<()> {
        // The reader handle is dropped before the write: one guard at a time, or the
        // write waits on a lock this thread still holds.
        let raw: Option<String> = {
            let conn = self.read_db();
            conn.query_row("SELECT options_json FROM scans WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .optional()?
        };
        let raw = raw.ok_or_else(|| anyhow!("scan not found"))?;

        // Go ignores an unmarshal failure and edits the zero value; the same choice
        // here keeps a corrupt row editable rather than unreadable.
        let mut options: Options = if raw.is_empty() {
            Options::default()
        } else {
            serde_json::from_str(&raw).unwrap_or_default()
        };
        options.schedule_interval_min = interval_min;
        options.schedule_paused = paused;
        options.webhook_url = webhook_url.trim().to_string();

        let payload = serde_json::to_string(&options)?;
        let conn = self.db();
        conn.execute(
            "UPDATE scans SET options_json=?1 WHERE id=?2",
            rusqlite::params![payload, id],
        )?;
        Ok(())
    }

    /// Store the pending crawl queue a stopped run captured.
    ///
    /// An empty slice writes `[]` — a finished run has no pending work, and a stale
    /// frontier would replay URLs the target has moved on from.
    pub fn set_crawl_frontier(&self, id: &str, items: &[FrontierItem]) -> Result<()> {
        let capped = &items[..items.len().min(MAX_CRAWL_FRONTIER_ITEMS)];
        let payload = if capped.is_empty() {
            "[]".to_string()
        } else {
            serde_json::to_string(capped)?
        };
        let conn = self.db();
        conn.execute(
            "UPDATE scans SET crawl_frontier_json=?1 WHERE id=?2",
            rusqlite::params![payload, id],
        )?;
        Ok(())
    }

    /// The pending queue saved by a stopped run; empty when there is none.
    pub fn crawl_frontier(&self, id: &str) -> Result<Vec<FrontierItem>> {
        let raw: Option<String> = {
            let conn = self.read_db();
            conn.query_row(
                "SELECT COALESCE(crawl_frontier_json,'') FROM scans WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?
        };
        let raw = raw.ok_or_else(|| anyhow!("scan not found"))?;
        if raw.is_empty() || raw == "[]" {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;
    use jsscan_core::testtemp::TestDir;

    fn open(dir: &TestDir) -> Store {
        Store::open(dir.db_path()).expect("open")
    }

    fn seed(store: &Store, options: &Options) {
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json)
                 VALUES ('s1', ?1, 'done', '2026-01-01T00:00:00Z', ?2)",
                rusqlite::params![
                    options.domain,
                    serde_json::to_string(options).expect("json")
                ],
            )
            .expect("scan");
    }

    fn options(store: &Store) -> Options {
        let raw: String = store
            .db()
            .query_row("SELECT options_json FROM scans WHERE id='s1'", [], |row| {
                row.get(0)
            })
            .expect("options");
        serde_json::from_str(&raw).expect("parse")
    }

    #[test]
    fn a_schedule_edit_preserves_every_other_option() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(
            &store,
            &Options {
                domain: "example.com".into(),
                live: true,
                auto_crawl: Some(true),
                schedule_interval_min: 0,
                ..Options::default()
            },
        );

        store
            .set_scan_schedule("s1", 90, false, "  https://hooks.example/x  ")
            .expect("schedule");

        let edited = options(&store);
        assert_eq!(edited.schedule_interval_min, 90);
        assert!(!edited.schedule_paused);
        assert_eq!(edited.webhook_url, "https://hooks.example/x", "trimmed");
        assert_eq!(edited.domain, "example.com");
        assert!(edited.live, "unrelated flags survive");
        assert_eq!(edited.auto_crawl, Some(true));
    }

    #[test]
    fn a_schedule_edit_on_a_missing_scan_is_an_error() {
        let dir = TestDir::new();
        let store = open(&dir);
        assert!(store.set_scan_schedule("nope", 10, false, "").is_err());
    }

    #[test]
    fn the_scheduler_stamp_is_written_where_the_reader_expects_it() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store, &Options::default());
        store
            .set_scheduled_at("s1", "2026-10-29T10:00:00Z")
            .expect("stamp");
        let stamp: String = store
            .read_db()
            .query_row("SELECT scheduled_at FROM scans WHERE id='s1'", [], |row| {
                row.get(0)
            })
            .expect("read");
        assert_eq!(stamp, "2026-10-29T10:00:00Z");
    }

    #[test]
    fn the_frontier_round_trips_with_the_go_field_names() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store, &Options::default());

        let items = vec![
            FrontierItem {
                url: "https://example.com/a".into(),
                host: "example.com".into(),
                scheme: "https".into(),
                source: "sitemap".into(),
                depth: 4,
                priority: 2,
            },
            FrontierItem {
                url: "https://example.com/b".into(),
                host: "example.com".into(),
                scheme: "https".into(),
                source: "link".into(),
                depth: 1,
                priority: 9,
            },
        ];
        store.set_crawl_frontier("s1", &items).expect("set");

        let raw: String = store
            .read_db()
            .query_row(
                "SELECT crawl_frontier_json FROM scans WHERE id='s1'",
                [],
                |row| row.get(0),
            )
            .expect("raw");
        assert!(
            raw.contains("\"url\"") && raw.contains("\"priority\""),
            "the column is the Go wire shape: {raw}"
        );

        assert_eq!(store.crawl_frontier("s1").expect("get"), items);
    }

    #[test]
    fn a_finished_run_clears_the_frontier() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store, &Options::default());

        store
            .set_crawl_frontier(
                "s1",
                &[FrontierItem {
                    url: "https://example.com/a".into(),
                    host: "example.com".into(),
                    scheme: "https".into(),
                    source: "link".into(),
                    depth: 1,
                    priority: 1,
                }],
            )
            .expect("set");
        store.set_crawl_frontier("s1", &[]).expect("clear");

        assert!(store.crawl_frontier("s1").expect("get").is_empty());
        let raw: String = store
            .read_db()
            .query_row(
                "SELECT crawl_frontier_json FROM scans WHERE id='s1'",
                [],
                |row| row.get(0),
            )
            .expect("raw");
        assert_eq!(
            raw, "[]",
            "a cleared frontier is an empty list, not a stale one"
        );
    }

    #[test]
    fn a_frontier_read_on_a_missing_scan_is_an_error() {
        let dir = TestDir::new();
        let store = open(&dir);
        assert!(store.crawl_frontier("nope").is_err());
    }
}
