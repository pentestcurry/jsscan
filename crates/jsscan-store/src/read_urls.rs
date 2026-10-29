//! Reading crawled URLs and the scope statistics derived from them.
//!
//! Ported from `summarizeURLs`, `countRouteEndpoints`, `urlPagePredicate`'s
//! scope helpers and `loadURLs` in `internal/platform`.
//!
//! The scope expression is the important part, and it is deliberately one
//! string built from the same parts as Go's:
//!
//! 1. A URL is out of scope when its host is not a live, in-scope host —
//!    expressed as a correlated `NOT EXISTS` rather than a join, so a host with
//!    no row does not silently make its URLs in-scope.
//! 2. An operator exclusion of the form `host` or `host/path` adds the host,
//!    and an absolute URL adds both the exact URL and its host. That second
//!    half surprises people; it is the Go behaviour and it is pinned by a test.
//!
//! The expression is spliced into three `SELECT` positions, so its `?`
//! placeholders repeat in the same order three times. That is why the argument
//! vector below is built by cloning the same list.

use anyhow::Result;
use jsscan_core::model::{UrlRow, UrlScopeStats};
use rusqlite::params_from_iter;

use crate::store::Store;
use crate::text::read_text;

/// Split exclusion patterns into bare hosts and exact URLs.
///
/// A pattern containing `://` or `/` is treated as a URL: it becomes an exact
/// match (minus one trailing slash) *and* contributes its host.
pub fn url_exclusion_parts(patterns: &[String]) -> (Vec<String>, Vec<String>) {
    use std::collections::BTreeSet;

    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut exact: BTreeSet<String> = BTreeSet::new();

    for raw in patterns {
        let raw = raw.trim().to_lowercase();
        if raw.is_empty() {
            continue;
        }
        if raw.contains("://") || raw.contains('/') {
            // Go trims exactly one trailing slash.
            let trimmed = raw.strip_suffix('/').unwrap_or(&raw);
            exact.insert(trimmed.to_string());

            let mut rest = raw.as_str();
            if let Some(index) = rest.find("://") {
                rest = &rest[index + 3..];
            }
            if let Some(index) = rest.find(['/', '?', '#']) {
                rest = &rest[..index];
            }
            if !rest.is_empty() {
                hosts.insert(rest.to_string());
            }
        } else {
            hosts.insert(raw);
        }
    }

    (hosts.into_iter().collect(), exact.into_iter().collect())
}

pub(crate) fn placeholders(n: usize) -> String {
    let mut out = String::with_capacity(n * 2);
    for index in 0..n {
        if index > 0 {
            out.push(',');
        }
        out.push('?');
    }
    out
}

/// The "this URL is out of scope" expression over the alias `u` (`scan_urls`).
///
/// Returns the SQL and the arguments it needs, in order.
pub fn out_of_scope_expression(url_excluded: &[String]) -> (String, Vec<String>) {
    let (hosts, exact) = url_exclusion_parts(url_excluded);

    let mut parts = vec![
        "NOT EXISTS (SELECT 1 FROM scan_hosts h WHERE h.scan_id=u.scan_id AND lower(h.host)=lower(u.host) AND h.status='alive' AND NOT EXISTS (SELECT 1 FROM scan_exclusions e WHERE e.scan_id=h.scan_id AND lower(e.host)=lower(h.host)))".to_string(),
    ];
    if !hosts.is_empty() {
        parts.push(format!("lower(u.host) IN ({})", placeholders(hosts.len())));
    }
    if !exact.is_empty() {
        parts.push(format!(
            "lower(CASE WHEN substr(u.url,-1)='/' THEN substr(u.url,1,length(u.url)-1) ELSE u.url END) IN ({})",
            placeholders(exact.len())
        ));
    }

    let mut args = hosts;
    args.extend(exact);
    (parts.join(" OR "), args)
}

/// Summarise a scan's URLs after out-of-scope removal.
///
/// The route count is the number of *endpoints*, not route rows: the same path
/// read out of three bundles is three rows and one endpoint. The row count is
/// reported beside it, because the rows are the evidence.
pub fn summarize_urls(
    store: &Store,
    scan_id: &str,
    url_excluded: &[String],
) -> Result<UrlScopeStats> {
    let (expression, args) = out_of_scope_expression(url_excluded);

    let sql = format!(
        "SELECT COUNT(*),
COALESCE(SUM(CASE WHEN {expression} THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN NOT ({expression}) AND lower(u.kind)='js' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN NOT ({expression}) AND lower(u.kind)='route' THEN 1 ELSE 0 END),0)
FROM scan_urls u WHERE u.scan_id=?"
    );

    let mut query_args: Vec<String> = Vec::with_capacity(args.len() * 3 + 1);
    for _ in 0..3 {
        query_args.extend(args.iter().cloned());
    }
    query_args.push(scan_id.to_string());

    let conn = store.read_db();
    let (total, excluded_count, js_in_scope, route_candidate_rows): (i64, i64, i64, i64) = conn
        .query_row(&sql, params_from_iter(query_args.iter()), |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;

    let endpoint_sql = format!(
        "SELECT COUNT(*) FROM (
  SELECT DISTINCT u.url FROM scan_urls u
  WHERE u.scan_id=? AND NOT ({expression}) AND lower(u.kind)='route')"
    );
    let mut endpoint_args: Vec<String> = Vec::with_capacity(args.len() + 1);
    endpoint_args.push(scan_id.to_string());
    endpoint_args.extend(args.iter().cloned());

    let route_candidates: i64 = conn.query_row(
        &endpoint_sql,
        params_from_iter(endpoint_args.iter()),
        |row| row.get(0),
    )?;

    Ok(UrlScopeStats {
        excluded_count,
        total,
        in_scope: total - excluded_count,
        js_in_scope,
        route_candidates,
        route_candidate_rows,
    })
}

/// Distinct route endpoints and the rows behind them, without scope filtering.
pub fn count_route_endpoints(store: &Store, scan_id: &str) -> Result<(i64, i64)> {
    let conn = store.read_db();
    let pair = conn.query_row(
        "SELECT COUNT(DISTINCT url), COUNT(*) FROM scan_urls
         WHERE scan_id=? AND lower(kind)='route'",
        [scan_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(pair)
}

/// Every stored URL row for a scan, ordered as the Go reader orders them.
pub fn load_urls(store: &Store, scan_id: &str) -> Result<Vec<UrlRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT host, url, status_code, content_type, title, kind, source, discovered_from, found_in,
                method, candidate_type, unverified, body_hash, parent_url, ws_status
         FROM scan_urls WHERE scan_id=? ORDER BY host, url",
    )?;
    let rows = stmt.query_map([scan_id], |row| {
        Ok(UrlRow {
            host: read_text(row, 0)?,
            url: read_text(row, 1)?,
            status_code: row.get(2)?,
            content_type: read_text(row, 3)?,
            title: read_text(row, 4)?,
            kind: read_text(row, 5)?,
            source: read_text(row, 6)?,
            discovered_from: read_text(row, 7)?,
            found_in: read_text(row, 8)?,
            method: read_text(row, 9)?,
            candidate_type: read_text(row, 10)?,
            unverified: row.get::<_, i64>(11)? != 0,
            body_hash: read_text(row, 12)?,
            parent_url: read_text(row, 13)?,
            ws_status: read_text(row, 14)?,
            ..UrlRow::default()
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// The operator's URL exclusions for a scan.
pub fn load_url_exclusions(store: &Store, scan_id: &str) -> Result<Vec<String>> {
    let conn = store.read_db();
    let mut stmt =
        conn.prepare("SELECT pattern FROM scan_url_exclusions WHERE scan_id=? ORDER BY pattern")?;
    let rows = stmt.query_map([scan_id], |row| read_text(row, 0))?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_host_is_a_host_exclusion() {
        let (hosts, exact) = url_exclusion_parts(&["API.Example.com ".to_string()]);
        assert_eq!(hosts, vec!["api.example.com"]);
        assert!(exact.is_empty());
    }

    #[test]
    fn an_absolute_url_is_an_exact_match_and_its_host() {
        let (hosts, exact) = url_exclusion_parts(&["https://App.Example.com/x/".to_string()]);
        assert_eq!(hosts, vec!["app.example.com"]);
        assert_eq!(exact, vec!["https://app.example.com/x"]);
    }

    #[test]
    fn a_path_pattern_takes_its_host() {
        let (hosts, exact) = url_exclusion_parts(&["example.com/private".to_string()]);
        assert_eq!(hosts, vec!["example.com"]);
        assert_eq!(exact, vec!["example.com/private"]);
    }

    #[test]
    fn empty_and_duplicate_patterns_collapse() {
        let (hosts, exact) = url_exclusion_parts(&[
            String::new(),
            "   ".to_string(),
            "a.test".to_string(),
            "A.TEST".to_string(),
        ]);
        assert_eq!(hosts, vec!["a.test"]);
        assert!(exact.is_empty());
    }

    #[test]
    fn the_expression_has_one_placeholder_per_argument() {
        let (sql, args) =
            out_of_scope_expression(&["a.test".to_string(), "https://b.test/x".to_string()]);
        assert_eq!(args, vec!["a.test", "b.test", "https://b.test/x"]);
        assert_eq!(sql.matches('?').count(), args.len());
        // Two hosts (the bare pattern and the URL's host), one exact URL.
        assert!(sql.contains("lower(u.host) IN (?,?)"), "{sql}");
        assert!(sql.contains("IN (?)"), "{sql}");
    }

    #[test]
    fn no_exclusions_leaves_only_the_liveness_clause() {
        let (sql, args) = out_of_scope_expression(&[]);
        assert!(args.is_empty());
        assert!(sql.starts_with("NOT EXISTS"));
        assert!(!sql.contains('?'));
    }
}
