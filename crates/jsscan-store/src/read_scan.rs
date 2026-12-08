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
use rusqlite::types::Value as SqlValue;
use rusqlite::{params_from_iter, OptionalExtension, Row};
use serde_json::{json, Map, Value};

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

const PARAM_COLUMNS: &str =
    "host, param_name, source_url, param_type, http_method, endpoint, body_shape,
     content_type, bound, value_kind, occurrences";

fn param_from_row(scan_id: &str, row: &Row<'_>) -> rusqlite::Result<ParamRow> {
    let mut param = ParamRow {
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
    };
    param.skeleton = skeleton_for(&param);
    Ok(param)
}

/// The stored parameter rows, without the read-side verb backfill or skeleton.
pub fn load_params(store: &Store, scan_id: &str) -> Result<Vec<ParamRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(&format!(
        "SELECT {PARAM_COLUMNS} FROM scan_params WHERE scan_id=? \
         ORDER BY host, param_name, endpoint"
    ))?;
    let rows = stmt.query_map([scan_id], |row| param_from_row(scan_id, row))?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// `(total, rows)` for the filtered, paged read `jsscan_params` needs: the
/// filters and the page run in SQL instead of materialising every stored row.
pub fn load_params_limited(
    store: &Store,
    scan_id: &str,
    host_filter: &str,
    type_filter: &str,
    offset: i64,
    limit: i64,
) -> Result<(i64, Vec<ParamRow>)> {
    let mut where_clause = "scan_id=?".to_string();
    let mut values: Vec<SqlValue> = vec![SqlValue::Text(scan_id.to_string())];
    if !host_filter.is_empty() {
        where_clause.push_str(" AND host LIKE ? ESCAPE '\\'");
        let escaped = host_filter
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        values.push(SqlValue::Text(format!("%{escaped}%")));
    }
    if !type_filter.is_empty() {
        where_clause.push_str(" AND param_type=?");
        values.push(SqlValue::Text(type_filter.to_string()));
    }

    let conn = store.read_db();
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM scan_params WHERE {where_clause}"),
        params_from_iter(values.iter()),
        |row| row.get(0),
    )?;

    let mut page_values = values;
    page_values.push(SqlValue::Integer(limit.max(1)));
    page_values.push(SqlValue::Integer(offset.max(0)));
    let mut stmt = conn.prepare(&format!(
        "SELECT {PARAM_COLUMNS} FROM scan_params WHERE {where_clause} \
         ORDER BY host, param_name, endpoint LIMIT ? OFFSET ?"
    ))?;
    let rows = stmt.query_map(params_from_iter(page_values.iter()), |row| {
        param_from_row(scan_id, row)
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok((total, out))
}

/// Go's `SkeletonFor`: the request a reader would send to exercise this parameter.
///
/// It is a display string, not a request builder — every unknown becomes a visible
/// placeholder rather than a guess, so a reader can tell "no verb recorded" from "GET".
pub fn skeleton_for(row: &ParamRow) -> String {
    let mut method = row.http_method.trim().to_uppercase();
    if method.is_empty() {
        method = "?".to_string();
    }
    let endpoint = || {
        let trimmed = row.endpoint.trim();
        if trimmed.is_empty() {
            "<endpoint?>".to_string()
        } else {
            trimmed.to_string()
        }
    };

    match row.param_type.as_str() {
        "body_json" => {
            let mut body = row.body_shape.clone();
            if body.is_empty() {
                body = "<body?>".to_string();
            }
            let content_type = row.content_type.trim();
            if content_type.is_empty() {
                format!("{method} {} {body}", endpoint())
            } else {
                format!("{method} {} [{content_type}] {body}", endpoint())
            }
        }
        "path" => format!("{method} {}", endpoint()),
        "query" => {
            let trimmed = row.endpoint.trim();
            if !trimmed.is_empty() {
                format!("{method} {trimmed}?{}=", row.param_name)
            } else {
                format!(
                    "{method} (from {}) ?{}=",
                    display_source(&row.source_url),
                    row.param_name
                )
            }
        }
        "graphql" => {
            let mut endpoint = row.endpoint.trim().to_string();
            if endpoint.is_empty() && looks_like_url(&row.source_url) {
                endpoint = row.source_url.clone();
            }
            if endpoint.is_empty() {
                return String::new();
            }
            // POST is the transport GraphQL servers accept, so an unrecorded verb does
            // not degrade the skeleton here.
            let method = if method == "?" {
                "POST".to_string()
            } else {
                method
            };
            let mut shape = row.body_shape.trim().to_string();
            if shape.is_empty() {
                shape = format!(r#"{{"query":"{}(...)"}}"#, row.param_name);
            }
            format!("{method} {endpoint} {shape}")
        }
        _ => String::new(),
    }
}

/// The JS/page hostname where the parameter was seen, not the full file URL.
fn display_source(source: &str) -> String {
    let rest = source
        .strip_prefix("https://")
        .or_else(|| source.strip_prefix("http://"));
    let Some(rest) = rest else {
        return "<source?>".to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or_default();
    if host.is_empty() {
        "<source?>".to_string()
    } else {
        host.to_string()
    }
}

fn looks_like_url(text: &str) -> bool {
    text.starts_with("http://") || text.starts_with("https://")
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
    let stored_excluded = load_exclusions(store, scan_id)?;
    let url_excluded = load_url_exclusions(store, scan_id)?;
    let url_scope = summarize_urls(store, scan_id, &url_excluded)?;

    // The summary is computed from marked rows, the same way the URL scope read
    // decides in-scope, so the two numbers cannot disagree. The stored list is
    // unioned with the derived published scope at read time (see
    // `effective_exclusions`), so older scans honour env-label rules too.
    let statuses = load_host_statuses(store, scan_id)?;
    let excluded = effective_exclusions(store, &scan.domain, &statuses, &stored_excluded);
    let marked_hosts = crate::scope::apply_host_exclusions(statuses, &excluded);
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

/// The stored authorisation record for `domain`, parsed — or `None` when
/// nothing was ever looked up. A corrupt row reads as absent: derivation is
/// a display aid at read time, never a load-bearing failure.
fn stored_record(store: &Store, domain: &str) -> Option<jsscan_vdp::Record> {
    let stored = store.get_vdp_record(domain).ok()??;
    serde_json::from_slice(&stored.record_json).ok()
}

/// The exclusion list a read should mark with: the operator's stored list
/// unioned with the hosts the derived published scope excludes.
///
/// Derivation runs at read time so a scan that predates its record (or ran
/// before the env-label rules landed) still displays the boundary the
/// record publishes. It only ever adds exclusions — traffic-monotonic.
fn effective_exclusions(
    store: &Store,
    domain: &str,
    hosts: &[HostRow],
    stored: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = stored.to_vec();
    let record = stored_record(store, domain);
    for host in crate::scope::derived_exclusions(domain, hosts, record.as_ref()) {
        if !out.contains(&host) {
            out.push(host);
        }
    }
    out
}

/// The scan's domain, or `None` when the id does not exist.
///
/// The tab reads that only need the domain (nuclei, tls, findings, evidence) use this
/// instead of the shell: building the whole shell to read one string would parse every
/// host and summarise every secret to answer a 404 check.
pub fn scan_domain(store: &Store, scan_id: &str) -> Result<Option<String>> {
    Ok(store
        .read_db()
        .query_row("SELECT domain FROM scans WHERE id=?1", [scan_id], |row| {
            read_text(row, 0)
        })
        .optional()?)
}

/// Whether the scan was created with operator credentials.
///
/// The Evidence tab shows it, because a 401 from a collection run means "your token is
/// stale" when this is true and "the page is not public" when it is not.
pub fn auth_configured(store: &Store, scan_id: &str) -> Result<bool> {
    let raw: Option<String> = store
        .read_db()
        .query_row(
            "SELECT options_json FROM scans WHERE id=?1",
            [scan_id],
            |row| row.get(0),
        )
        .optional()?;
    let configured = raw
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|options| {
            options
                .get("auth_config")
                .map(|value| !value.is_null())
                .or(Some(false))
        })
        .unwrap_or(false);
    Ok(configured)
}

/// The scan's session cookies as `name=value` pairs, for callers that hand the
/// browser the operator's login — the render pass is the only one.
///
/// `auth_config` stays opaque everywhere else; this reads just the cookie list and
/// drops anything that is not a named pair, so a malformed row renders anonymously
/// rather than failing.
pub fn auth_cookies(store: &Store, scan_id: &str) -> Result<Vec<String>> {
    let raw: Option<String> = store
        .read_db()
        .query_row(
            "SELECT options_json FROM scans WHERE id=?1",
            [scan_id],
            |row| row.get(0),
        )
        .optional()?;
    let mut cookies = Vec::new();
    if let Some(options) = raw.and_then(|raw| serde_json::from_str::<Value>(&raw).ok()) {
        if let Some(list) = options
            .get("auth_config")
            .and_then(|auth| auth.get("cookies"))
            .and_then(Value::as_array)
        {
            for cookie in list {
                let name = cookie.get("name").and_then(Value::as_str).unwrap_or("");
                let value = cookie.get("value").and_then(Value::as_str).unwrap_or("");
                if !name.is_empty() {
                    cookies.push(format!("{name}={value}"));
                }
            }
        }
    }
    Ok(cookies)
}

/// `ScopeStats`: alive hosts after out-of-scope removal, plus the two exclusion counts
/// that mean different things — patterns written and hosts actually matched.
fn scope_stats(hosts: &[HostRow], excluded_patterns: usize) -> Value {
    let mut excluded_hosts = 0i64;
    let mut alive_total = 0i64;
    let mut alive_in_scope = 0i64;
    let mut alive_out_of_scope = 0i64;

    for host in hosts {
        if host.out_of_scope {
            excluded_hosts += 1;
        }
        if host.status != "alive" {
            continue;
        }
        alive_total += 1;
        if host.out_of_scope {
            alive_out_of_scope += 1;
        } else {
            alive_in_scope += 1;
        }
    }

    json!({
        "excluded_count": excluded_patterns,
        "excluded_hosts": excluded_hosts,
        "alive_total": alive_total,
        "alive_in_scope": alive_in_scope,
        "alive_out_of_scope": alive_out_of_scope,
    })
}

/// The scan-open shell, serialised exactly as Go's `Scan` struct serialises it.
///
/// Returning JSON rather than the `ScanShell` struct is deliberate: the Go contract is
/// a struct with `omitempty` on half its fields plus four stored summary blobs
/// (`enum_json`, `live_json`, `crawl_json`, `nuclei_json`) that are decoded and written
/// back verbatim. Passing those through as JSON keeps every key the Go server would send
/// without re-modelling summaries this layer does not interpret.
pub fn get_scan_shell_json(store: &Store, scan_id: &str) -> Result<Option<Value>> {
    let head = {
        let conn = store.read_db();
        conn.query_row(
            "SELECT domain, status, created_at, finished_at, options_json, warnings_json,
                    error, enum_json, live_json, crawl_json, COALESCE(nuclei_json,''),
                    COALESCE(progress_json,''), COALESCE(stopped_stage,''),
                    COALESCE(progress_at,'')
             FROM scans WHERE id=?1",
            [scan_id],
            |row| {
                Ok((
                    read_text(row, 0)?,
                    read_text(row, 1)?,
                    read_text(row, 2)?,
                    row.get::<_, Option<String>>(3)?,
                    read_text(row, 4)?,
                    read_text(row, 5)?,
                    read_text(row, 6)?,
                    read_text(row, 7)?,
                    read_text(row, 8)?,
                    read_text(row, 9)?,
                    read_text(row, 10)?,
                    read_text(row, 11)?,
                    read_text(row, 12)?,
                    read_text(row, 13)?,
                ))
            },
        )
        .optional()?
    };
    let Some((
        domain,
        status,
        created_at,
        finished_at,
        options_json,
        warnings_json,
        error,
        enum_json,
        live_json,
        crawl_json,
        nuclei_json,
        progress_json,
        stopped_stage,
        progress_at,
    )) = head
    else {
        return Ok(None);
    };

    let mut out = Map::new();
    out.insert("id".into(), json!(scan_id));
    out.insert("domain".into(), json!(domain));
    out.insert("status".into(), json!(status));
    out.insert("created_at".into(), json!(created_at));
    if let Some(finished) = finished_at.filter(|value| !value.is_empty()) {
        out.insert("finished_at".into(), json!(finished));
    }

    // The operator's own session credentials are dropped from every read path; a found
    // secret is not (that rule is about findings, not about the scanner's identity).
    // Go decodes the stored options into its Options struct and re-marshals it, so a row
    // written as `{}` still reads back with every field that has no `omitempty` (domain,
    // live, sources, tools). Passing the stored bytes through would answer `{}` where the
    // Go shell answers the full default shape.
    let mut options: Value = if options_json.is_empty() {
        json!({})
    } else {
        match serde_json::from_str::<jsscan_core::model::Options>(&options_json) {
            Ok(parsed) => serde_json::to_value(parsed).unwrap_or_else(|_| json!({})),
            Err(_) => json!({}),
        }
    };
    if let Some(map) = options.as_object_mut() {
        map.remove("auth_config");
        map.remove("secondary_auth");
    }
    out.insert("options".into(), options);

    let warnings: Value = if warnings_json.is_empty() {
        json!([])
    } else {
        serde_json::from_str(&warnings_json).unwrap_or_else(|_| json!([]))
    };
    if warnings.as_array().is_some_and(|list| !list.is_empty()) {
        out.insert("warnings".into(), warnings);
    }
    if !error.is_empty() {
        out.insert("error".into(), json!(error));
    }
    if !stopped_stage.is_empty() {
        out.insert("stopped_stage".into(), json!(stopped_stage));
    }

    for (key, raw) in [
        ("enum", &enum_json),
        ("live", &live_json),
        ("crawl", &crawl_json),
        ("nuclei", &nuclei_json),
    ] {
        if raw.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(raw) {
            if !value.is_null() {
                out.insert(key.into(), value);
            }
        }
    }

    // A stored crawl summary may predate the endpoint count, and the rows are the
    // truth: recompute it so the summary never quotes a number the data contradicts.
    if let Some(counts) = out
        .get_mut("crawl")
        .and_then(|crawl| crawl.get_mut("counts"))
        .and_then(Value::as_object_mut)
    {
        if let Ok((endpoints, rows)) = crate::read_urls::count_route_endpoints(store, scan_id) {
            if endpoints > 0 {
                counts.insert("route".into(), json!(endpoints));
                counts.insert("route_rows".into(), json!(rows));
            }
        }
    }

    out.insert(
        "secret_rollup".into(),
        serde_json::to_value(secret_rollup(store, scan_id)?)?,
    );

    // Always present (0 included): the Evidence tab badge must be able to
    // say "never collected" apart from "collected, found nothing" — the 0
    // is itself the honest count when no run exists yet.
    let evidence = evidence_count(store, scan_id)?;
    out.insert("evidence_count".into(), json!(evidence));

    let stored_excluded = load_exclusions(store, scan_id)?;
    let statuses = load_host_statuses(store, scan_id)?;
    let scan_domain_str = out
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let excluded = effective_exclusions(store, &scan_domain_str, &statuses, &stored_excluded);
    let marked = crate::scope::apply_host_exclusions(statuses, &excluded);
    out.insert("scope".into(), scope_stats(&marked, excluded.len()));
    out.insert(
        "host_summary".into(),
        serde_json::to_value(crate::scope::host_summary(&marked))?,
    );

    let name_count: i64 = store.read_db().query_row(
        "SELECT COUNT(*) FROM scan_names WHERE scan_id=?1",
        [scan_id],
        |row| row.get(0),
    )?;
    if name_count > 0 {
        out.insert("name_count".into(), json!(name_count));
    }

    let nuclei = load_nuclei(store, scan_id)?;
    if !nuclei.is_empty() {
        out.insert("nuclei_results".into(), serde_json::to_value(&nuclei)?);
    }

    let url_excluded = load_url_exclusions(store, scan_id)?;
    let url_scope = summarize_urls(store, scan_id, &url_excluded)?;
    if !excluded.is_empty() {
        out.insert("excluded".into(), serde_json::to_value(&excluded)?);
    }
    if !url_excluded.is_empty() {
        out.insert("url_excluded".into(), serde_json::to_value(&url_excluded)?);
    }
    out.insert("url_scope".into(), serde_json::to_value(url_scope)?);

    if !progress_json.is_empty() {
        if let Ok(progress) = serde_json::from_str::<Value>(&progress_json) {
            if !progress.is_null() {
                out.insert("progress".into(), progress);
            }
        }
    }
    if !progress_at.is_empty() {
        out.insert("progress_at".into(), json!(progress_at));
    }

    Ok(Some(Value::Object(out)))
}

/// The full scan, as Go's `GetScan` serialises it: the shell's header fields plus every
/// row array (names, hosts, urls, secrets, params) and the scope stats.
///
/// This is the export read. It is deliberately not what a scan page opens with — the shell
/// exists because 44k parameter rows and 22k secret rows are not a page header — but an
/// export is exactly the caller that wants them all.
#[allow(clippy::expect_used)]
pub fn get_scan_full_json(store: &Store, scan_id: &str) -> Result<Option<Value>> {
    let Some(mut shell) = get_scan_shell_json(store, scan_id)? else {
        return Ok(None);
    };

    let stored_excluded = load_exclusions(store, scan_id)?;
    let all_hosts = load_hosts(store, scan_id)?;
    let full_domain = shell
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let excluded = effective_exclusions(store, &full_domain, &all_hosts, &stored_excluded);
    let marked_hosts = crate::scope::apply_host_exclusions(all_hosts, &excluded);
    let scope = scope_stats(&marked_hosts, excluded.len());

    let url_excluded = load_url_exclusions(store, scan_id)?;
    // Go's row-loaded read marks twice: ApplyURLExclusions for the operator's
    // exclusions, then markUnscannedURLs — a URL whose host never answered is out
    // of scope, and the export's rows and scope stats both carry that verdict.
    let urls = crate::read_url_page::mark_unscanned_urls(
        crate::read_url_page::apply_url_exclusions(
            crate::read_urls::load_urls(store, scan_id)?,
            &url_excluded,
            &excluded,
        ),
        &marked_hosts,
    );

    let names = load_names(store, scan_id)?;
    let secrets = crate::read_secrets::load_secrets(store, scan_id)?;
    let params = load_params(store, scan_id)?;

    let object = shell
        .as_object_mut()
        .expect("the shell builder returns an object");
    // The shell carries a summary and a name count because it has no row arrays; the full
    // read carries the arrays and the scope instead.
    object.remove("host_summary");
    object.remove("name_count");
    object.insert("scope".into(), scope);
    // The TLS records are stored verbatim, and Go normalises them on every read: a nil
    // slice becomes [] and the legacy ja3 keys fold away. The tab routes do this too; an
    // export that skipped it would hand a reader the stored nulls.
    let hosts_json: Vec<Value> = marked_hosts
        .iter()
        .map(|host| {
            let mut value = serde_json::to_value(host).unwrap_or(Value::Null);
            if let Some(tls) = value.get_mut("tls_info") {
                *tls = jsscan_core::tlsinfo::normalise(tls.take());
            }
            value
        })
        .collect();
    object.insert("hosts".into(), Value::Array(hosts_json));
    object.insert("names".into(), serde_json::to_value(&names)?);
    object.insert("urls".into(), serde_json::to_value(&urls)?);
    object.insert("secrets".into(), serde_json::to_value(&secrets)?);
    object.insert("params".into(), serde_json::to_value(&params)?);
    // Go's `urlScopeStats` over the marked rows — not the SQL summary the shell
    // carries. On the row-loaded path every in-scope route row counts as a
    // candidate and `route_candidate_rows` is never filled; the quirk is the
    // reference's shape, and the export must match it.
    let total = urls.len() as i64;
    let excluded_count = urls.iter().filter(|url| url.out_of_scope).count() as i64;
    let js_in_scope = urls
        .iter()
        .filter(|url| !url.out_of_scope && url.kind.eq_ignore_ascii_case("js"))
        .count() as i64;
    let route_candidates = urls
        .iter()
        .filter(|url| !url.out_of_scope && url.kind.eq_ignore_ascii_case("route"))
        .count() as i64;
    object.insert(
        "url_scope".into(),
        json!({
            "total": total,
            "excluded_count": excluded_count,
            "in_scope": total - excluded_count,
            "js_in_scope": js_in_scope,
            "route_candidates": route_candidates,
            "route_candidate_rows": 0,
        }),
    );
    Ok(Some(shell))
}

/// The row counts a caching reader validates against.
///
/// A crawl or a verify-secrets pass on a *finished* scan leaves the status alone, so the
/// status cannot see it; the counts and the verdict checksum can.
pub fn scan_fingerprint(store: &Store, scan_id: &str) -> Result<Option<Value>> {
    let row = store
        .read_db()
        .query_row(
            "SELECT sc.domain, sc.status, COALESCE(sc.finished_at, ''),
               (SELECT COUNT(*) FROM scan_urls WHERE scan_id = sc.id),
               (SELECT COUNT(*) FROM scan_secrets WHERE scan_id = sc.id),
               (SELECT COUNT(*) FROM scan_params WHERE scan_id = sc.id),
               (SELECT COUNT(*) FROM scan_findings WHERE scan_id = sc.id),
               (SELECT COUNT(*) FROM scan_hosts WHERE scan_id = sc.id),
               (SELECT COUNT(*) FROM scan_names WHERE scan_id = sc.id),
               (SELECT COUNT(*) FROM scan_exclusions WHERE scan_id = sc.id),
               (SELECT COALESCE(SUM(CASE WHEN verified IS NULL THEN 0 WHEN verified != 0 THEN 2 ELSE 1 END), 0)
                  FROM scan_secrets WHERE scan_id = sc.id)
             FROM scans sc WHERE sc.id = ?1",
            [scan_id],
            |row| {
                Ok((
                    read_text(row, 0)?,
                    read_text(row, 1)?,
                    read_text(row, 2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()?;

    let Some((
        domain,
        status,
        finished,
        urls,
        secrets,
        params,
        findings,
        hosts,
        names,
        exclusions,
        verdict_weight,
    )) = row
    else {
        return Ok(None);
    };

    let mut out = Map::new();
    out.insert("scan_id".into(), json!(scan_id));
    out.insert("domain".into(), json!(domain));
    out.insert("status".into(), json!(status));
    out.insert("urls".into(), json!(urls));
    out.insert("secrets".into(), json!(secrets));
    out.insert("params".into(), json!(params));
    out.insert("findings".into(), json!(findings));
    out.insert("hosts".into(), json!(hosts));
    out.insert("names".into(), json!(names));
    out.insert("exclusions".into(), json!(exclusions));
    out.insert("verdict_weight".into(), json!(verdict_weight));
    if !finished.is_empty() {
        out.insert("finished_at".into(), json!(finished));
    }
    Ok(Some(Value::Object(out)))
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
