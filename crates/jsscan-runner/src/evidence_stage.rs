//! Post-crawl evidence auto-collection.
//!
//! The Evidence tab was populated only by a manual click on
//! `POST /api/scans/{id}/evidence/collect`, so in practice it stayed empty
//! (0 rows, 0 runs across the store). When a scan opts in
//! (`collect_evidence`), the pipeline runs the same bounded collection
//! after verification: OpenAPI discovery against up to 25 responding
//! in-scope hosts, plus targeted Wayback for the domain. Passive sources
//! only — no credentials are sent to third parties, and the target gets a
//! clean client unless the scan's own auth was configured.
//!
//! The fetch step is injected so the selection/persistence logic is tested
//! without a network; `collect_evidence_live` wires the crawl `Session`.

use std::time::Duration;

use jsscan_evidence::fetch::{collect, CollectOptions};
use jsscan_store::Store;

const MAX_HOSTS: usize = 25;
const WAYBACK_LIMIT: usize = 200;
const WAYBACK_DELAY: Duration = Duration::from_secs(3);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct EvidenceReport {
    pub collected: usize,
    pub hosts: usize,
    pub warnings: Vec<String>,
}

/// Collect evidence for one scan and persist it. `get` is the same shape the
/// evidence crate's adapters expect: `(url, headers) -> (status, body)`.
/// An empty host selection still records the run, so the tab can say
/// "collected, nothing responded" instead of asking forever.
pub fn collect_evidence_for_scan<F>(
    store: &Store,
    scan_id: &str,
    domain: &str,
    mut get: F,
) -> Result<EvidenceReport, String>
where
    F: FnMut(&str, &[(String, String)]) -> Result<(u16, Vec<u8>), String>,
{
    let hosts = load_hosts(store, scan_id)?;
    let selected = select_hosts(&hosts, MAX_HOSTS);
    let sources: Vec<String> = vec!["openapi".to_string(), "wayback".to_string()];

    let options = CollectOptions {
        domain: domain.to_string(),
        hosts: selected.clone(),
        wayback_limit: WAYBACK_LIMIT,
        wayback_delay: WAYBACK_DELAY,
    };
    let mut getter: &mut dyn FnMut(&str, &[(String, String)]) -> Result<(u16, Vec<u8>), String> =
        &mut |url: &str, headers: &[(String, String)]| get(url, headers);
    let found = collect(&sources, &options, &mut getter);

    let stamp = jsscan_core::timeutil::now_rfc3339_nano();
    let rows: Vec<jsscan_store::write::EvidenceRow> = found
        .rows
        .iter()
        .map(|row| jsscan_store::write::EvidenceRow {
            source: row.source.clone(),
            host: row.host.clone(),
            kind: row.kind.clone(),
            url: row.url.clone(),
            path: row.path.clone(),
            method: row.method.clone(),
            status_code: i64::from(row.status_code),
            title: row.title.clone(),
            detail: row.detail.clone(),
            note: row.note.clone(),
            fetched_at: stamp.clone(),
        })
        .collect();

    let collected = rows.len();
    let host_count = selected.len() as i64;
    jsscan_store::insert_evidence(store, scan_id, &rows).map_err(|e| e.to_string())?;
    jsscan_store::record_evidence_run(store, scan_id, &sources, collected as i64, host_count)
        .map_err(|e| e.to_string())?;

    Ok(EvidenceReport {
        collected,
        hosts: selected.len(),
        warnings: found.warnings,
    })
}

/// Live wiring: GET through the crawl session with the Verify profile, the
/// same client the manual collect endpoint uses.
pub fn collect_evidence_live(
    store: &Store,
    scan_id: &str,
    domain: &str,
) -> Result<EvidenceReport, String> {
    use jsscan_net::client::{profile, Stage};
    let mut session = jsscan_crawl::Session::new();
    let p = profile(Stage::Verify, 1);
    let user_agent = "jsscan-evidence/1.0 (authorized security assessment)";
    collect_evidence_for_scan(store, scan_id, domain, |url, headers| {
        match session.probe("GET", url, &p, user_agent, headers, &[]) {
            Ok(fetched) => Ok((fetched.status, fetched.body)),
            Err(error) => Err(error.to_string()),
        }
    })
}

fn load_hosts(
    store: &Store,
    scan_id: &str,
) -> Result<Vec<jsscan_core::model::HostRow>, String> {
    jsscan_store::load_hosts(store, scan_id).map_err(|e| e.to_string())
}

/// The same host rule the manual endpoint applies (`select_hosts`):
/// alive or alive-restricted, responded (`code != 0`), not out of scope.
fn select_hosts(hosts: &[jsscan_core::model::HostRow], max: usize) -> Vec<String> {
    let mut out: Vec<String> = hosts
        .iter()
        .filter(|host| {
            !host.host.trim().is_empty()
                && !host.out_of_scope
                && (host.status == "alive" || host.status == "alive_restricted")
                && host.code != 0
        })
        .map(|host| host.host.trim().to_ascii_lowercase())
        .collect();
    out.sort();
    out.dedup();
    out.truncate(max);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn seeded_store() -> (TestDir, Store) {
        let dir = TestDir::new();
        let store = Store::open(dir.path().join("scans.db")).expect("store");
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json) VALUES ('s1', 'a.test', 'crawling', '2026-12-07T00:00:00Z', '{}')",
                (),
            )
            .expect("scan");
        for (host, status, code) in [
            ("api.a.test", "alive", 200),
            ("dead.a.test", "dead", 0),
            ("web.a.test", "alive_restricted", 401),
        ] {
            store
                .db()
                .execute(
                    "INSERT INTO scan_hosts (scan_id, host, status, code) VALUES ('s1', ?1, ?2, ?3)",
                    (host, status, code),
                )
                .expect("host");
        }
        (dir, store)
    }

    #[test]
    fn collects_openapi_rows_and_records_the_run() {
        let (_dir, store) = seeded_store();
        let spec = br#"{"openapi":"3.0.0","paths":{"/users":{"get":{"summary":"list"}}}}"#;
        let report = collect_evidence_for_scan(&store, "s1", "a.test", |url, _headers| {
            if url.contains("/openapi.json") {
                Ok((200, spec.to_vec()))
            } else if url.contains("web.archive.org") {
                Ok((200, b"[]".to_vec()))
            } else {
                Ok((404, b"{}".to_vec()))
            }
        })
        .expect("collect");

        assert!(report.collected > 0, "spec rows persisted: {report:?}");
        assert_eq!(report.hosts, 2, "dead host excluded");
        let rows: i64 = store
            .db()
            .query_row(
                "SELECT COUNT(*) FROM scan_evidence WHERE scan_id='s1'",
                (),
                |r| r.get(0),
            )
            .expect("rows");
        assert_eq!(rows as usize, report.collected);
        let runs: i64 = store
            .db()
            .query_row(
                "SELECT COUNT(*) FROM scan_evidence_runs WHERE scan_id='s1'",
                (),
                |r| r.get(0),
            )
            .expect("runs");
        assert_eq!(runs, 1);
    }

    #[test]
    fn an_empty_selection_still_records_the_attempt() {
        let (_dir, store) = seeded_store();
        store
            .db()
            .execute("DELETE FROM scan_hosts WHERE scan_id='s1'", ())
            .expect("clear");
        let report = collect_evidence_for_scan(&store, "s1", "a.test", |_url, _| {
            Ok((200, b"[]".to_vec()))
        })
        .expect("collect");
        assert_eq!(report.hosts, 0);
        let runs: i64 = store
            .db()
            .query_row(
                "SELECT COUNT(*) FROM scan_evidence_runs WHERE scan_id='s1'",
                (),
                |r| r.get(0),
            )
            .expect("runs");
        assert_eq!(runs, 1, "the attempt is recorded so the tab stops asking");
    }
}
