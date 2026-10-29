//! The scan row loaders: names, hosts, params, nuclei, exclusions, evidence count.
//!
//! Ported from `loadNames`, `loadHosts`, `loadExclusions`, `loadParams`,
//! `loadNuclei` and the evidence count in `internal/platform`.
//!
//! The JSON blob columns (`ips_json`, `tech_hints_json`, `dns_records_json`,
//! `open_ports_json`, `extractor_results_json`, `tags_json`, `reference_json`,
//! `sources_json`) are decoded with a failure ignored — the Go readers do the
//! same, because a malformed blob should cost that one field, not the scan.
//!
//! Not yet ported, and both are read-side enrichments rather than storage:
//!
//! - `backfillPathMethods` fills a path parameter's verb from the verified route
//!   row whose template matches it.
//! - `SkeletonFor` renders the stored request context for display.
//!
//! Both live above the store (they need the route table and the skeleton
//! renderer), so `load_params` returns the stored columns only.

use anyhow::Result;
use jsscan_core::model::{HostRow, NameRow, NucleiResultRow, ParamRow, ScanShell};
use rusqlite::Row;

use crate::read_secrets::secret_rollup;
use crate::read_urls::{load_url_exclusions, summarize_urls};
use crate::store::Store;
use crate::text::read_text;

fn json_vec<T: serde::de::DeserializeOwned + Default>(raw: &str) -> T {
    serde_json::from_str(raw).unwrap_or_default()
}

/// The enumerated names and the sources that reported each one.
pub fn load_names(store: &Store, scan_id: &str) -> Result<Vec<NameRow>> {
    let conn = store.read_db();
    let mut stmt =
        conn.prepare("SELECT name, sources_json FROM scan_names WHERE scan_id=? ORDER BY name")?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(NameRow {
            name: read_text(row, 0)?,
            sources: json_vec(&read_text(row, 1)?),
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Every live-check result for a scan.
pub fn load_hosts(store: &Store, scan_id: &str) -> Result<Vec<HostRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT host, status, ips_json, code, location, tls_valid, COALESCE(tls_info_json,''),
                reason, elapsed_ms, cname, response_hash, content_length, tech_hints_json,
                takeover_provider, takeover_vulnerable, takeover_claimable, dns_records_json,
                open_ports_json, ech_adserved
         FROM scan_hosts WHERE scan_id=? ORDER BY host",
    )?;

    let rows = stmt.query_map([scan_id], host_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn host_row(row: &Row<'_>) -> rusqlite::Result<HostRow> {
    let tls_valid: Option<i64> = row.get(5)?;
    let tls_info_raw = read_text(row, 6)?;
    let takeover_vulnerable: Option<i64> = row.get(14)?;
    let takeover_claimable: Option<i64> = row.get(15)?;
    let dns_records_raw = read_text(row, 16)?;
    let open_ports_raw = read_text(row, 17)?;

    Ok(HostRow {
        host: read_text(row, 0)?,
        status: read_text(row, 1)?,
        ips: json_vec(&read_text(row, 2)?),
        code: row.get(3)?,
        location: read_text(row, 4)?,
        tls_valid: tls_valid.map(|value| value == 1),
        reason: read_text(row, 7)?,
        elapsed_ms: row.get(8)?,
        cname: read_text(row, 9)?,
        response_hash: read_text(row, 10)?,
        content_length: row.get(11)?,
        tech_hints: json_vec(&read_text(row, 12)?),
        takeover_provider: read_text(row, 13)?,
        takeover_vulnerable: takeover_vulnerable.map(|value| value == 1).unwrap_or(false),
        takeover_claimable: takeover_claimable.map(|value| value == 1).unwrap_or(false),
        dns_records: if dns_records_raw.is_empty() {
            Default::default()
        } else {
            json_vec(&dns_records_raw)
        },
        open_ports: if open_ports_raw.is_empty() {
            Vec::new()
        } else {
            json_vec(&open_ports_raw)
        },
        ech_adserved: row.get::<_, i64>(18)? == 1,
        tls_info: if tls_info_raw.is_empty() {
            None
        } else {
            serde_json::from_str(&tls_info_raw).ok()
        },
        ..HostRow::default()
    })
}

/// The scan's out-of-scope host list.
pub fn load_exclusions(store: &Store, scan_id: &str) -> Result<Vec<String>> {
    let conn = store.read_db();
    let mut stmt =
        conn.prepare("SELECT host FROM scan_exclusions WHERE scan_id=? ORDER BY host")?;
    let rows = stmt.query_map([scan_id], |row| read_text(row, 0))?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// The stored parameter rows, without the read-side verb backfill or skeleton.
pub fn load_params(store: &Store, scan_id: &str) -> Result<Vec<ParamRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT host, param_name, source_url, param_type, http_method, endpoint, body_shape,
                content_type, bound, value_kind, occurrences
         FROM scan_params WHERE scan_id=? ORDER BY host, param_name, endpoint",
    )?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(ParamRow {
            scan_id: scan_id.to_string(),
            host: read_text(row, 0)?,
            param_name: read_text(row, 1)?,
            source_url: read_text(row, 2)?,
            param_type: read_text(row, 3)?,
            http_method: read_text(row, 4)?,
            endpoint: read_text(row, 5)?,
            body_shape: read_text(row, 6)?,
            content_type: read_text(row, 7)?,
            bound: row.get::<_, i64>(8)? != 0,
            value_kind: read_text(row, 9)?,
            occurrences: row.get::<_, i64>(10)?.max(0) as u32,
            ..ParamRow::default()
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// The nuclei findings for a scan, strongest severity first.
pub fn load_nuclei(store: &Store, scan_id: &str) -> Result<Vec<NucleiResultRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT template_id, template, type, host, matched_at, matcher_name, extractor_results_json,
                ip, timestamp, curl_command, severity, tags_json, reference_json, description
         FROM scan_nuclei WHERE scan_id=? ORDER BY severity DESC, template_id",
    )?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(NucleiResultRow {
            template_id: read_text(row, 0)?,
            template_name: read_text(row, 1)?,
            r#type: read_text(row, 2)?,
            host: read_text(row, 3)?,
            matched_at: read_text(row, 4)?,
            matcher_name: read_text(row, 5)?,
            extractor_results: json_vec(&read_text(row, 6)?),
            ip: read_text(row, 7)?,
            timestamp: read_text(row, 8)?,
            curl_command: read_text(row, 9)?,
            severity: read_text(row, 10)?,
            tags: json_vec(&read_text(row, 11)?),
            reference: json_vec(&read_text(row, 12)?),
            description: read_text(row, 13)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// How many evidence rows a scan holds — the Evidence tab's badge.
pub fn evidence_count(store: &Store, scan_id: &str) -> Result<i64> {
    let conn = store.read_db();
    let count = conn.query_row(
        "SELECT COUNT(*) FROM scan_evidence WHERE scan_id=?",
        [scan_id],
        |row| row.get(0),
    )?;
    Ok(count)
}

/// The two fields the summary needs from each host.
///
/// The full `load_hosts` parses every row's TLS info and tech hints, and the
/// shell refresh runs on every progress frame. The summary cannot use anything
/// but the name and the status, so it does not pay for the rest.
pub fn load_host_statuses(store: &Store, scan_id: &str) -> Result<Vec<HostRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare("SELECT host, status FROM scan_hosts WHERE scan_id=?")?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(HostRow {
            host: read_text(row, 0)?,
            status: read_text(row, 1)?,
            ..HostRow::default()
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// The scan row itself, without any of the child tables.
pub fn load_scan_row(store: &Store, scan_id: &str) -> Result<Option<jsscan_core::model::Scan>> {
    use jsscan_core::model::Scan;
    use rusqlite::OptionalExtension;

    let conn = store.read_db();
    let row = conn
        .query_row(
            "SELECT domain, status, created_at, finished_at, options_json, warnings_json, error,
                    enum_json, live_json, COALESCE(progress_json,''), COALESCE(crawl_json,''),
                    COALESCE(stopped_stage,''), COALESCE(nuclei_json,''), COALESCE(scheduled_at,''),
                    COALESCE(progress_at,'')
             FROM scans WHERE id=?",
            [scan_id],
            |row| {
                let finished_at: Option<String> = row.get(3)?;
                let options_json = read_text(row, 4)?;
                let warnings_json = read_text(row, 5)?;
                let progress_json = read_text(row, 9)?;
                Ok((
                    read_text(row, 0)?,
                    read_text(row, 1)?,
                    read_text(row, 2)?,
                    finished_at,
                    options_json,
                    warnings_json,
                    read_text(row, 6)?,
                    progress_json,
                    read_text(row, 11)?,
                    read_text(row, 14)?,
                ))
            },
        )
        .optional()?;

    let Some((
        domain,
        status,
        created_at,
        finished_at,
        options_json,
        warnings_json,
        error,
        progress_json,
        stopped_stage,
        progress_at,
    )) = row
    else {
        return Ok(None);
    };

    Ok(Some(Scan {
        id: scan_id.to_string(),
        domain,
        status,
        created_at,
        finished_at: finished_at.filter(|value| !value.is_empty()),
        options: serde_json::from_str(&options_json).unwrap_or_default(),
        warnings: serde_json::from_str(&warnings_json).unwrap_or_default(),
        error,
        stopped_stage,
        progress: if progress_json.is_empty() {
            None
        } else {
            serde_json::from_str(&progress_json).ok()
        },
        progress_at,
    }))
}

/// The scan-open read: the row plus the counts a page needs before any tab
/// opens, and without the row arrays.
pub fn get_scan_shell(store: &Store, scan_id: &str) -> Result<ScanShell> {
    use anyhow::anyhow;

    let scan = load_scan_row(store, scan_id)?.ok_or_else(|| anyhow!("scan not found"))?;

    let name_count: i64 = store.read_db().query_row(
        "SELECT COUNT(*) FROM scan_names WHERE scan_id=?",
        [scan_id],
        |row| row.get(0),
    )?;
    let evidence = evidence_count(store, scan_id)?;
    let rollup = secret_rollup(store, scan_id)?;
    let excluded = load_exclusions(store, scan_id)?;
    let url_excluded = load_url_exclusions(store, scan_id)?;
    let url_scope = summarize_urls(store, scan_id, &url_excluded)?;

    // The summary is computed from marked rows, the same way the URL scope read
    // decides in-scope, so the two numbers cannot disagree.
    let marked_hosts =
        crate::scope::apply_host_exclusions(load_host_statuses(store, scan_id)?, &excluded);
    let summary = crate::scope::host_summary(&marked_hosts);

    Ok(ScanShell {
        id: scan.id,
        domain: scan.domain,
        status: scan.status,
        created_at: scan.created_at,
        finished_at: scan.finished_at,
        options: scan.options,
        warnings: scan.warnings,
        error: scan.error,
        stopped_stage: scan.stopped_stage,
        progress: scan.progress,
        progress_at: scan.progress_at,
        name_count,
        evidence_count: evidence,
        secret_rollup: rollup,
        excluded,
        url_excluded,
        url_scope,
        host_summary: summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn seed(store: &Store) {
        let conn = store.db();
        conn.execute(
            "INSERT INTO scans (id, domain, status, created_at, options_json)
             VALUES ('s1','example.com','done','2026-01-01T00:00:00Z','{}')",
            [],
        )
        .expect("scan");
        conn.execute(
            "INSERT INTO scan_names (scan_id, name, sources_json) VALUES
             ('s1','a.example.com','[\"ct\",\"subfinder\"]'), ('s1','b.example.com','[]')",
            [],
        )
        .expect("names");
        conn.execute(
            r#"INSERT INTO scan_hosts
               (scan_id, host, status, ips_json, code, tls_valid, tls_info_json, elapsed_ms,
                tech_hints_json, takeover_vulnerable, dns_records_json, open_ports_json, ech_adserved)
               VALUES
               ('s1','a.example.com','alive','["1.2.3.4"]',200,1,'{"version":"TLS1.3"}',12,
                '["nginx"]',1,'{"A":["1.2.3.4"]}','[443,80]',1),
               ('s1','b.example.com','dead','[]',0,NULL,'',40,'[]',0,'','',0)"#,
            [],
        )
        .expect("hosts");
        conn.execute(
            "INSERT INTO scan_exclusions (scan_id, host) VALUES ('s1','z.example.com')",
            [],
        )
        .expect("exclusions");
        conn.execute(
            "INSERT INTO scan_params (scan_id, host, param_name, endpoint, bound, occurrences)
             VALUES ('s1','a.example.com','id','/users/:id',1,3)",
            [],
        )
        .expect("params");
        conn.execute(
            "INSERT INTO scan_nuclei (scan_id, template_id, host, severity, tags_json)
             VALUES ('s1','cve-x','a.example.com','high','[\"cve\"]')",
            [],
        )
        .expect("nuclei");
        conn.execute(
            "INSERT INTO scan_evidence (scan_id, source, kind, fetched_at)
             VALUES ('s1','wayback','url','2026-01-01T00:00:00Z')",
            [],
        )
        .expect("evidence");
    }

    fn open(dir: &TestDir) -> Store {
        Store::open(dir.db_path()).expect("open")
    }

    #[test]
    fn names_and_sources_decode() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);
        let names = load_names(&store, "s1").expect("names");
        assert_eq!(names.len(), 2);
        assert_eq!(names[0].name, "a.example.com");
        assert_eq!(names[0].sources, vec!["ct", "subfinder"]);
        assert!(names[1].sources.is_empty());
    }

    #[test]
    fn hosts_decode_their_json_columns_and_tri_state_tls() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);
        let hosts = load_hosts(&store, "s1").expect("hosts");
        assert_eq!(hosts.len(), 2);

        let alive = &hosts[0];
        assert_eq!(alive.host, "a.example.com");
        assert_eq!(alive.ips, vec!["1.2.3.4"]);
        assert_eq!(alive.tls_valid, Some(true));
        assert_eq!(alive.tech_hints, vec!["nginx"]);
        assert_eq!(alive.open_ports, vec![443, 80]);
        assert_eq!(
            alive.dns_records.get("A").map(Vec::as_slice),
            Some(&["1.2.3.4".to_string()][..])
        );
        assert!(alive.ech_adserved);
        assert!(alive.takeover_vulnerable);
        assert_eq!(
            alive.tls_info.as_ref().and_then(|info| info.get("version")),
            Some(&serde_json::json!("TLS1.3"))
        );

        let dead = &hosts[1];
        assert_eq!(
            dead.tls_valid, None,
            "NULL is 'never checked', not false — the JSON omits it"
        );
        assert_eq!(dead.elapsed_ms, 40);
        assert!(dead.tls_info.is_none());
    }

    #[test]
    fn params_carry_the_request_context() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);
        let params = load_params(&store, "s1").expect("params");
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].param_name, "id");
        assert_eq!(params[0].endpoint, "/users/:id");
        assert!(params[0].bound);
        assert_eq!(params[0].occurrences, 3);
        assert_eq!(params[0].scan_id, "s1");
    }

    #[test]
    fn nuclei_rows_decode_their_json_columns() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);
        let rows = load_nuclei(&store, "s1").expect("nuclei");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].template_id, "cve-x");
        assert_eq!(rows[0].severity, "high");
        assert_eq!(rows[0].tags, vec!["cve"]);
    }

    #[test]
    fn exclusions_and_evidence_count() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);
        assert_eq!(
            load_exclusions(&store, "s1").expect("exclusions"),
            vec!["z.example.com"]
        );
        assert_eq!(evidence_count(&store, "s1").expect("count"), 1);
    }
}
