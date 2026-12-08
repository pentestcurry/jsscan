//! The paged URL read.
//!
//! Ported from `GetURLPage` and `GetURLPageByHost` (the dashboard's default,
//! host-unit-paged read), `urlPagePredicate`, `ApplyURLExclusions` and
//! `markUnscannedURLs`.
//!
//! Paging happens in SQL and then two passes run over the page:
//!
//! 1. **Operator exclusions** mark rows out of scope. This is a second pass
//!    because the SQL predicate already filters on scope; the marking is what
//!    lets the UI show *why* a row is present but greyed out.
//! 2. **Unscanned marking** flags a URL whose host is not a live, in-scope host —
//!    a URL discovered on a host that never answered is evidence, not a target.
//!
//! Search escapes `\`, `%` and `_` before building the `LIKE`, so a path with a
//! percent sign is searched literally instead of matching everything.

use anyhow::Result;
use jsscan_core::model::{HostRow, UrlPage, UrlRow};
use rusqlite::params_from_iter;
use rusqlite::types::Value;

use crate::read_urls::{out_of_scope_expression, placeholders};
use crate::store::Store;
use crate::text::read_text;

pub struct UrlPageArgs<'a> {
    pub scan_id: &'a str,
    /// The scan's URL exclusions (`scan_url_exclusions`).
    pub url_excluded: &'a [String],
    /// The scan's host exclusions (`scan_exclusions`).
    pub host_excluded: &'a [String],
    /// The scan's hosts, for the unscanned marking.
    pub hosts: &'a [HostRow],
    pub offset: i64,
    pub limit: i64,
    /// in_scope | out_of_scope | page | js | other | route | verified |
    /// unverified | config-probe | ws-discovery | "" for everything.
    pub filter: &'a str,
    pub search: &'a str,
    /// Host paging only: "" (name order) | count_asc | count_desc. The row
    /// paged read has no sort arm — its ORDER BY is fixed to host, url.
    pub sort: &'a str,
    /// Host paging only: most URLs returned per host. `0` means no cap. The
    /// page then reports `host_totals` and `truncated_hosts`, so a cut host is
    /// never rendered as a complete one.
    pub max_urls_per_host: i64,
}

/// The WHERE clause over the alias `u`, plus its arguments.
fn page_predicate(args: &UrlPageArgs<'_>) -> (String, Vec<Value>) {
    let mut where_clause = "u.scan_id=?".to_string();
    let mut values: Vec<Value> = vec![Value::Text(args.scan_id.to_string())];
    let mut scope_applied = false;

    // Built at most once per filter: it carries the exclusion placeholders, and
    // repeating it means repeating every one of its arguments in the same order.
    let (scope_expr, scope_args) = out_of_scope_expression(args.url_excluded);

    match args.filter {
        "in_scope" => {
            where_clause.push_str(&format!(" AND NOT ({scope_expr})"));
            values.extend(scope_args.iter().map(|a| Value::Text(a.clone())));
            scope_applied = true;
        }
        "out_of_scope" => {
            where_clause.push_str(&format!(" AND ({scope_expr})"));
            values.extend(scope_args.iter().map(|a| Value::Text(a.clone())));
            scope_applied = true;
        }
        "page" | "js" | "other" | "route" => {
            where_clause.push_str(" AND lower(u.kind)=?");
            values.push(Value::Text(args.filter.to_string()));
            where_clause.push_str(&format!(" AND NOT ({scope_expr})"));
            values.extend(scope_args.iter().map(|a| Value::Text(a.clone())));
            scope_applied = true;
        }
        "verified" | "unverified" => {
            // Route rows the soft-404 check settled (or failed to settle).
            where_clause.push_str(" AND lower(u.kind)='route' AND u.unverified=?");
            values.push(Value::Integer(i64::from(args.filter == "unverified")));
            where_clause.push_str(&format!(" AND NOT ({scope_expr})"));
            values.extend(scope_args.iter().map(|a| Value::Text(a.clone())));
            scope_applied = true;
        }
        "config-probe" | "ws-discovery" => {
            // Discovery labels, not kinds: they live in discovered_from.
            where_clause.push_str(" AND lower(u.discovered_from)=?");
            values.push(Value::Text(args.filter.to_string()));
        }
        _ => {}
    }
    let _ = scope_applied;

    let search = args.search.trim();
    if !search.is_empty() {
        let escaped = search
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        where_clause.push_str(
            " AND (u.url LIKE ? ESCAPE '\\' OR u.host LIKE ? ESCAPE '\\' OR u.title LIKE ? ESCAPE '\\')",
        );
        let pattern = format!("%{escaped}%");
        values.push(Value::Text(pattern.clone()));
        values.push(Value::Text(pattern.clone()));
        values.push(Value::Text(pattern));
    }

    (where_clause, values)
}

fn url_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UrlRow> {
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
}

pub fn get_url_page(store: &Store, args: &UrlPageArgs<'_>) -> Result<UrlPage> {
    let limit = if args.limit < 1 {
        100
    } else {
        args.limit.min(2000)
    };
    let offset = args.offset.max(0);

    let (where_clause, values) = page_predicate(args);
    let conn = store.read_db();

    let count_sql = format!("SELECT COUNT(*) FROM scan_urls u WHERE {where_clause}");
    let total: i64 = conn.query_row(&count_sql, params_from_iter(values.iter()), |row| {
        row.get(0)
    })?;

    let page_sql = format!(
        "SELECT u.host, u.url, u.status_code, u.content_type, u.title, u.kind, u.source,
                u.discovered_from, u.found_in, u.method, u.candidate_type, u.unverified,
                u.body_hash, u.parent_url, u.ws_status
         FROM scan_urls u WHERE {where_clause}
         ORDER BY u.host ASC, u.url ASC LIMIT ? OFFSET ?"
    );
    let mut page_args = values;
    page_args.push(Value::Integer(limit));
    page_args.push(Value::Integer(offset));

    let mut stmt = conn.prepare(&page_sql)?;
    let rows = stmt.query_map(params_from_iter(page_args.iter()), url_row)?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row?);
    }

    items = apply_url_exclusions(items, args.url_excluded, args.host_excluded);
    items = mark_unscanned_urls(items, args.hosts);

    Ok(UrlPage {
        items,
        offset,
        limit,
        total,
        total_urls: 0,
        group_by: "url".to_string(),
        ..UrlPage::default()
    })
}

/// Bounds how many rows one host page may return, since a page of hosts would
/// otherwise pull every URL a busy host ever served (`hostPageRowCap`).
const HOST_PAGE_ROW_CAP: i64 = 20_000;

/// The dashboard's default read: pages in host units. `offset` and `limit`
/// count subdomains, and every URL belonging to the selected hosts comes back
/// with them — a "50 per page" control means 50 subdomains, not 50 rows.
/// `total` is therefore the host count and `total_urls` the row count.
pub fn get_url_page_by_host(store: &Store, args: &UrlPageArgs<'_>) -> Result<UrlPage> {
    let limit = if args.limit < 1 {
        100
    } else {
        args.limit.min(2000)
    };
    let offset = args.offset.max(0);

    let conn = store.read_db();
    conn.query_row(
        "SELECT id FROM scans WHERE id=?",
        params_from_iter([Value::Text(args.scan_id.to_string())]),
        |_| Ok(()),
    )
    .map_err(|err| match err {
        rusqlite::Error::QueryReturnedNoRows => anyhow::anyhow!("scan not found"),
        other => other.into(),
    })?;

    let (where_clause, values) = page_predicate(args);

    let count_sql =
        format!("SELECT COUNT(DISTINCT u.host), COUNT(*) FROM scan_urls u WHERE {where_clause}");
    let (total_hosts, total_urls): (i64, i64) =
        conn.query_row(&count_sql, params_from_iter(values.iter()), |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;

    // A count sort ranks subdomains by how many URLs each has, which needs
    // grouping; without one the hosts come back in name order.
    let host_sql = match args.sort {
        "count_desc" | "count_asc" => {
            let dir = if args.sort == "count_asc" {
                "ASC"
            } else {
                "DESC"
            };
            format!(
                "SELECT u.host FROM scan_urls u WHERE {where_clause} \
                 GROUP BY u.host ORDER BY COUNT(*) {dir}, u.host ASC LIMIT ? OFFSET ?"
            )
        }
        _ => format!(
            "SELECT DISTINCT u.host FROM scan_urls u WHERE {where_clause} \
             ORDER BY u.host ASC LIMIT ? OFFSET ?"
        ),
    };
    let mut host_args = values.clone();
    host_args.push(Value::Integer(limit));
    host_args.push(Value::Integer(offset));
    let mut host_stmt = conn.prepare(&host_sql)?;
    let page_hosts: Vec<String> = host_stmt
        .query_map(params_from_iter(host_args.iter()), |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut page = UrlPage {
        items: Vec::new(),
        offset,
        limit,
        total: total_hosts,
        total_urls,
        group_by: "host".to_string(),
        ..UrlPage::default()
    };
    if page_hosts.is_empty() {
        return Ok(page);
    }

    // Per-host totals: what the cap will cut, so the client can say
    // "first N of M" instead of rendering a partial host as complete.
    let cap = args.max_urls_per_host.max(0);
    let mut host_totals: std::collections::BTreeMap<String, i64> =
        std::collections::BTreeMap::new();
    if cap > 0 {
        let mut total_args = values.clone();
        for host in &page_hosts {
            total_args.push(Value::Text(host.clone()));
        }
        let totals_sql = format!(
            "SELECT u.host, COUNT(*) FROM scan_urls u \
             WHERE {where_clause} AND u.host IN ({}) GROUP BY u.host",
            placeholders(page_hosts.len())
        );
        let mut stmt = conn.prepare(&totals_sql)?;
        let rows = stmt.query_map(params_from_iter(total_args.iter()), |row| {
            Ok((read_text(row, 0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (host, total) = row?;
            host_totals.insert(host, total);
        }
    }

    let mut row_args = values;
    for host in &page_hosts {
        row_args.push(Value::Text(host.clone()));
    }
    let page_sql = if cap > 0 {
        row_args.push(Value::Integer(cap));
        row_args.push(Value::Integer(HOST_PAGE_ROW_CAP));
        format!(
            "SELECT host, url, status_code, content_type, title, kind, source,
                    discovered_from, found_in, method, candidate_type, unverified,
                    body_hash, parent_url, ws_status
             FROM (
                 SELECT u.host, u.url, u.status_code, u.content_type, u.title, u.kind, u.source,
                        u.discovered_from, u.found_in, u.method, u.candidate_type, u.unverified,
                        u.body_hash, u.parent_url, u.ws_status,
                        ROW_NUMBER() OVER (PARTITION BY u.host ORDER BY u.url ASC) AS rn
                 FROM scan_urls u WHERE {where_clause} AND u.host IN ({})
             ) WHERE rn <= ? ORDER BY host ASC, url ASC LIMIT ?",
            placeholders(page_hosts.len())
        )
    } else {
        row_args.push(Value::Integer(HOST_PAGE_ROW_CAP));
        format!(
            "SELECT u.host, u.url, u.status_code, u.content_type, u.title, u.kind, u.source,
                    u.discovered_from, u.found_in, u.method, u.candidate_type, u.unverified,
                    u.body_hash, u.parent_url, u.ws_status
             FROM scan_urls u WHERE {where_clause} AND u.host IN ({})
             ORDER BY u.host ASC, u.url ASC LIMIT ?",
            placeholders(page_hosts.len())
        )
    };
    let mut stmt = conn.prepare(&page_sql)?;
    let rows = stmt.query_map(params_from_iter(row_args.iter()), url_row)?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row?);
    }

    // The client groups rows by first appearance, so they come back in
    // host-page order — a count or descending sort is not alphabetical.
    let rank: std::collections::HashMap<String, usize> = page_hosts
        .iter()
        .enumerate()
        .map(|(index, host)| (host.clone(), index))
        .collect();
    items.sort_by_key(|row| rank.get(&row.host).copied().unwrap_or(usize::MAX));

    items = apply_url_exclusions(items, args.url_excluded, args.host_excluded);
    items = mark_unscanned_urls(items, args.hosts);
    if cap > 0 {
        page.truncated_hosts = page_hosts
            .iter()
            .filter(|host| host_totals.get(*host).copied().unwrap_or(0) > cap)
            .cloned()
            .collect();
        page.host_totals = host_totals;
    }
    page.items = items;
    Ok(page)
}

/// Mark rows matched by an exclusion pattern. The row stays in the page; the
/// flag is what the UI renders.
pub fn apply_url_exclusions(
    urls: Vec<UrlRow>,
    url_excluded: &[String],
    host_excluded: &[String],
) -> Vec<UrlRow> {
    use std::collections::HashSet;

    let mut hosts: HashSet<String> = HashSet::new();
    let mut exact: HashSet<String> = HashSet::new();

    let mut add = |raw: &str| {
        let raw = raw.trim().to_lowercase();
        if raw.is_empty() {
            return;
        }
        if raw.contains("://") || raw.contains('/') {
            exact.insert(raw.strip_suffix('/').unwrap_or(&raw).to_string());
            // A full URL also excludes its host.
            let mut rest = raw.as_str();
            if let Some(index) = rest.find("://") {
                rest = &rest[index + 3..];
            }
            match rest.find(['/', '?', '#']) {
                Some(index) => {
                    hosts.insert(rest[..index].to_string());
                }
                None => {
                    hosts.insert(rest.to_string());
                }
            }
            return;
        }
        hosts.insert(raw);
    };

    for pattern in url_excluded {
        add(pattern);
    }
    for pattern in host_excluded {
        add(pattern);
    }

    urls.into_iter()
        .map(|mut url| {
            let key = url.url.trim_end_matches('/').to_lowercase();
            let mut host = url.host.to_lowercase();
            if host.is_empty() {
                host = host_from_url(&url.url).to_lowercase();
            }
            if exact.contains(&key) || hosts.contains(&host) {
                url.out_of_scope = true;
            }
            url
        })
        .collect()
}

fn host_from_url(raw: &str) -> String {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    rest.split(['/', '?', '#']).next().unwrap_or("").to_string()
}

/// Flag rows whose host is not a live, in-scope host.
pub fn mark_unscanned_urls(urls: Vec<UrlRow>, hosts: &[HostRow]) -> Vec<UrlRow> {
    use std::collections::HashSet;

    let allowed: HashSet<String> = hosts
        .iter()
        .filter(|host| host.status == "alive" && !host.out_of_scope)
        .map(|host| host.host.to_lowercase())
        .collect();

    urls.into_iter()
        .map(|mut url| {
            if !allowed.contains(&url.host.to_lowercase()) {
                url.out_of_scope = true;
            }
            url
        })
        .collect()
}
