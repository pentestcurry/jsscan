//! The write path: batch inserts and the buffered writer.
//!
//! Ported from the insert helpers and `BatchWriter` in
//! `internal/platform/store.go`. Every comment in the Go original describes a
//! failure that actually happened, so the behaviours they describe are
//! reproduced literally:
//!
//! - All five kinds share **one** transaction. Every `BEGIN`/`COMMIT` on the
//!   `/mnt/d` store pays a 9p-grade WAL lock round-trip, and five per flush
//!   serialised the crawl's persistence behind the single writer.
//! - If the shared transaction fails, each kind retries **alone**. A kind that
//!   still fails keeps its rows buffered for the next flush; a kind that
//!   succeeds is cleared instead of being held hostage by a sibling.
//! - Clearing a buffer before the insert result is known is how one failing
//!   insert silently destroyed every row in a batch.
//! - `close()` flushes **before** marking the writer closed, because
//!   `flush_locked` refuses to run once closed — the wrong order dropped every
//!   row still buffered at teardown.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::Result;
use jsscan_core::model::{FindingRow, NucleiResultRow, NucleiSummary, ParamRow, SecretRow, UrlRow};
use rusqlite::{params, OptionalExtension, Transaction};

use crate::store::Store;

/// The default when a caller passes a non-positive batch size.
pub const DEFAULT_BATCH_SIZE: usize = 100;
/// The default when a caller passes a zero flush interval.
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_millis(500);

// --- insert bodies -------------------------------------------------------

/// Both URL kinds go to the same table; the batch writer keeps them in separate
/// buffers only so a route burst cannot flush a page batch early.
pub(crate) fn insert_urls_tx(tx: &Transaction<'_>, scan_id: &str, urls: &[UrlRow]) -> Result<()> {
    let mut stmt = tx.prepare(
        "INSERT INTO scan_urls
  (scan_id,host,url,status_code,content_type,title,kind,source,discovered_from,found_in,method,candidate_type,unverified,body_hash,parent_url,ws_status)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id,host,url,kind) DO NOTHING",
    )?;
    for url in urls {
        let (discovered_from, found_in) = split_source_of(url);
        stmt.execute(params![
            scan_id,
            url.host,
            url.url,
            url.status_code,
            url.content_type,
            url.title,
            url.kind,
            url.source,
            discovered_from,
            found_in,
            url.method,
            url.candidate_type,
            url.unverified,
            url.body_hash,
            url.parent_url,
            url.ws_status,
        ])?;
    }
    Ok(())
}

pub(crate) fn insert_routes_tx(
    tx: &Transaction<'_>,
    scan_id: &str,
    routes: &[UrlRow],
) -> Result<()> {
    insert_urls_tx(tx, scan_id, routes)
}

pub(crate) fn insert_params_tx(
    tx: &Transaction<'_>,
    scan_id: &str,
    rows: &[ParamRow],
) -> Result<()> {
    let mut stmt = tx.prepare(
        "INSERT INTO scan_params
  (scan_id,host,param_name,source_url,param_type,http_method,endpoint,body_shape,content_type,bound,value_kind,occurrences)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id,host,param_name,source_url,endpoint) DO UPDATE SET
    occurrences = CASE WHEN excluded.occurrences > occurrences THEN excluded.occurrences ELSE occurrences END,
    bound = excluded.bound,
    value_kind = excluded.value_kind",
    )?;
    for row in rows {
        stmt.execute(params![
            scan_id,
            row.host,
            row.param_name,
            row.source_url,
            row.param_type,
            row.http_method,
            row.endpoint,
            row.body_shape,
            row.content_type,
            row.bound,
            row.value_kind,
            occurrence_count(row.occurrences),
        ])?;
    }
    Ok(())
}

pub(crate) fn insert_secrets_tx(
    tx: &Transaction<'_>,
    scan_id: &str,
    rows: &[SecretRow],
) -> Result<()> {
    let mut stmt = tx.prepare(
        "INSERT INTO scan_secrets
  (scan_id, type, value, context, source_url, line_number, severity, description, entropy, confidence, note,
   ast_sink_type, enclosing_symbol_path, webpack_module_id, token_meta_json, policy_status)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
  ON CONFLICT(scan_id, type, value) DO UPDATE SET occurrences = scan_secrets.occurrences + 1",
    )?;
    // Cross-domain repeat count for the repeat-prone types (the entropy family
    // and credential_in_url): recomputed for every row carrying the value on
    // each insert, so earlier scans' rows catch up. Other typed detectors are
    // never touched and stored values never change.
    let mut domain_stmt = tx.prepare(
        "UPDATE scan_secrets SET domain_count = (
           SELECT COUNT(DISTINCT scan_id) FROM scan_secrets
           WHERE type IN ('high_entropy_string', 'credential_in_url') AND value = ?1
         ) WHERE type IN ('high_entropy_string', 'credential_in_url') AND value = ?1",
    )?;
    for row in rows {
        let (sink, symbol, module, meta, policy) = secret_defaults(row);
        stmt.execute(params![
            scan_id,
            row.r#type,
            row.value,
            row.context,
            row.source_url,
            row.line_number,
            row.severity,
            row.description,
            row.entropy,
            row.confidence,
            row.note,
            sink,
            symbol,
            module,
            meta,
            policy,
        ])?;
        if matches!(
            row.r#type.as_str(),
            "high_entropy_string" | "credential_in_url"
        ) {
            domain_stmt.execute(params![row.value])?;
        }
    }
    Ok(())
}

/// One evidence row, as stored.
///
/// A struct rather than a `serde_json::Value` because this is the write path: a reader
/// can afford to pass through whatever the table holds, but a writer that guesses at
/// columns writes the wrong one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceRow {
    pub source: String,
    pub host: String,
    pub kind: String,
    pub url: String,
    pub path: String,
    pub method: String,
    pub status_code: i64,
    pub title: String,
    pub detail: String,
    pub note: String,
    pub fetched_at: String,
}

/// Replace a scan's enumeration summary. Kept separate from `merge_names`
/// because resolution produces the counts after the names are merged.
pub fn set_enum_summary(store: &Store, scan_id: &str, summary: &serde_json::Value) -> Result<()> {
    store.db().execute(
        "UPDATE scans SET enum_json=?1 WHERE id=?2",
        params![summary.to_string(), scan_id],
    )?;
    Ok(())
}

/// Merge enumerated names into `scan_names`, unioning sources per name.
///
/// Ported from Go's `MergeEnum`: a rescan accumulates names instead of
/// replacing them, and a name reported by two sources keeps both. The whole
/// set is rewritten in one transaction because the table's primary key is the
/// dedupe and a partial merge would leave a half-updated source list.
pub fn merge_names(store: &Store, scan_id: &str, names: &[(String, Vec<String>)]) -> Result<usize> {
    if names.is_empty() {
        return Ok(0);
    }
    let mut merged: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in crate::read_scan::load_names(store, scan_id)? {
        merged.insert(row.name, row.sources.into_iter().collect());
    }
    for (name, sources) in names {
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let entry = merged.entry(name).or_default();
        for source in sources {
            let source = source.trim();
            if !source.is_empty() {
                entry.insert(source.to_string());
            }
        }
    }
    let mut conn = store.db();
    let transaction = conn.transaction()?;
    transaction.execute("DELETE FROM scan_names WHERE scan_id=?1", params![scan_id])?;
    {
        let mut statement = transaction
            .prepare("INSERT INTO scan_names (scan_id, name, sources_json) VALUES (?1, ?2, ?3)")?;
        for (name, sources) in &merged {
            let sources: Vec<&str> = sources.iter().map(String::as_str).collect();
            statement.execute(params![
                scan_id,
                name,
                serde_json::to_string(&sources).unwrap_or_else(|_| "[]".to_string())
            ])?;
        }
    }
    transaction.commit()?;
    Ok(merged.len())
}

/// Store the original identifiers a source map names.
///
/// Ported from `InsertSourceNames`: `INSERT OR IGNORE` because one symbol legitimately
/// appears in several maps, and the table's primary key is the dedupe.
pub fn insert_source_names(
    store: &Store,
    scan_id: &str,
    host: &str,
    source_url: &str,
    names: &[String],
) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let transaction = conn.transaction()?;
    {
        let mut statement = transaction.prepare(
            "INSERT OR IGNORE INTO scan_source_names (scan_id, host, source_url, name)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        for name in names {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            statement.execute(rusqlite::params![scan_id, host, source_url, name])?;
        }
    }
    transaction.commit()?;
    Ok(())
}

/// Store the export→import bindings a crawl resolved.
///
/// Ported from `InsertModuleExports`: `INSERT OR IGNORE` because the same fact can be
/// resolved twice (a rescan of an unchanged bundle), and a fact stated twice is still one
/// fact.
pub fn insert_module_exports(store: &Store, scan_id: &str, rows: &[ModuleExportRow]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let transaction = conn.transaction()?;
    {
        let mut statement = transaction.prepare(
            "INSERT OR IGNORE INTO scan_module_exports
             (scan_id, host, source_url, module_id, exported_symbol, ref_url)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for row in rows {
            statement.execute(rusqlite::params![
                scan_id,
                row.host,
                row.source_url,
                row.module_id,
                row.exported_symbol,
                row.ref_url
            ])?;
        }
    }
    transaction.commit()?;
    Ok(())
}

/// One stored binding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleExportRow {
    pub host: String,
    pub source_url: String,
    pub module_id: String,
    pub exported_symbol: String,
    pub ref_url: String,
}

/// Record one evidence collection attempt.
///
/// Written even when nothing was found, so the tab can say "collected, nothing found"
/// instead of "never collected".
pub fn record_evidence_run(
    store: &Store,
    scan_id: &str,
    sources: &[String],
    rows_found: i64,
    hosts: i64,
) -> Result<()> {
    store.db().execute(
        "INSERT INTO scan_evidence_runs (scan_id, collected_at, sources_json, rows_found, hosts)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![
            scan_id,
            jsscan_core::timeutil::now_rfc3339_nano(),
            serde_json::to_string(sources).unwrap_or_else(|_| "[]".to_string()),
            rows_found,
            hosts
        ],
    )?;
    Ok(())
}

/// Record one evidence row's active-verification verdict.
///
/// Ported from `MarkEvidenceVerified`. `verify_status` is the status the probe actually
/// saw, or 0 when the probe could not ask; the note carries why, because "the provider
/// refused" and "the probe failed" both leave `verified=0` and only the note separates them.
pub fn mark_evidence_verified(
    store: &Store,
    scan_id: &str,
    id: i64,
    verified: bool,
    status: i64,
    note: &str,
) -> Result<()> {
    store.db().execute(
        "UPDATE scan_evidence SET verified=?1, verify_status=?2, note=?3 WHERE id=?4 AND scan_id=?5",
        rusqlite::params![i64::from(verified), status, note, id, scan_id],
    )?;
    Ok(())
}

/// Record one mined route's confirmation verdict.
///
/// `verified=true` confirms the route exists (flips `unverified` off);
/// `false` rejects it (404/410/405 or a soft-404 baseline match) — the row
/// stays either way, so the URI tab can show what the server declared but
/// does not serve. `status` is what the probe actually saw. The PK is
/// `(scan_id, host, url, kind)`; `kind` is pinned so a same-URL page row can
/// never be flipped by a route verdict.
pub fn mark_route_verified(
    store: &Store,
    scan_id: &str,
    host: &str,
    url: &str,
    verified: bool,
    status: i64,
) -> Result<()> {
    store.db().execute(
        "UPDATE scan_urls SET unverified=?1, status_code=?2 WHERE scan_id=?3 AND host=?4 AND url=?5 AND kind='route'",
        rusqlite::params![i64::from(!verified), status, scan_id, host, url],
    )?;
    Ok(())
}

/// Record the status a route probe saw without touching `unverified`: the
/// row was asked about but not answered distinctly (429/5xx/transport), so
/// it stays a candidate with the evidence of the attempt.
pub fn set_route_probe_status(
    store: &Store,
    scan_id: &str,
    host: &str,
    url: &str,
    status: i64,
) -> Result<()> {
    store.db().execute(
        "UPDATE scan_urls SET status_code=?1 WHERE scan_id=?2 AND host=?3 AND url=?4 AND kind='route'",
        rusqlite::params![status, scan_id, host, url],
    )?;
    Ok(())
}

/// Record a WebSocket handshake verdict on a `ws-discovery` route row.
///
/// `kind='route'` is pinned so a same-URL page row can never be written: the
/// verdict belongs to the discovered endpoint, not to whatever page shares its
/// path.
pub fn set_ws_status(
    store: &Store,
    scan_id: &str,
    host: &str,
    url: &str,
    status: &str,
) -> Result<()> {
    store.db().execute(
        "UPDATE scan_urls SET ws_status=?1 WHERE scan_id=?2 AND host=?3 AND url=?4 AND kind='route'",
        rusqlite::params![status, scan_id, host, url],
    )?;
    Ok(())
}

/// Record one active-verification verdict and the reason behind it.
///
/// A verified pair is promoted to `critical`; a checked pair keeps its severity (the JS
/// still leaked the string — the provider just refused it). The detail is kept because a
/// false verdict covers both "the provider rejected it" and "the probe failed", and only
/// the detail tells them apart.
///
/// Returns the number of rows updated: the same value found in six bundles is one row
/// per (type, value), so this is normally 1.
pub fn set_secret_verdict(
    store: &crate::store::Store,
    scan_id: &str,
    secret_type: &str,
    value: &str,
    verified: bool,
    detail: &str,
) -> Result<usize> {
    let promoted = if verified { "critical" } else { "" };
    let updated = store.db().execute(
        "UPDATE scan_secrets
         SET verified=?, verify_detail=?,
             severity=CASE WHEN ? != '' THEN ? ELSE severity END
         WHERE scan_id=? AND type=? AND value=?",
        rusqlite::params![
            if verified { 1 } else { 0 },
            detail,
            promoted,
            promoted,
            scan_id,
            secret_type,
            value
        ],
    )?;
    Ok(updated)
}

/// Record an opt-in LLM judge verdict on one secret row.
///
/// A proposal, never a confirmation: `verified` is untouched. The reason
/// carries the model's one-line justification (and confidence) so the row
/// stays auditable in the UI. Returns rows updated.
pub fn set_secret_judge_verdict(
    store: &crate::store::Store,
    scan_id: &str,
    secret_type: &str,
    value: &str,
    verdict: &str,
    reason: &str,
) -> Result<usize> {
    let updated = store.db().execute(
        "UPDATE scan_secrets SET judge_verdict=?, judge_reason=? WHERE scan_id=? AND type=? AND value=?",
        rusqlite::params![verdict, reason, scan_id, secret_type, value],
    )?;
    Ok(updated)
}

/// How many rows of a scan carry a judge verdict, by label.
pub fn secret_judge_counts(store: &crate::store::Store, scan_id: &str) -> Result<(i64, i64, i64, i64)> {
    let conn = store.read_db();
    let counts = conn.query_row(
        "SELECT COALESCE(SUM(CASE WHEN judge_verdict != '' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN judge_verdict = 'credential' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN judge_verdict = 'publishable' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN judge_verdict = 'noise' THEN 1 ELSE 0 END), 0)
         FROM scan_secrets WHERE scan_id=?",
        [scan_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    Ok(counts)
}

/// Turn the opt-in live credential check on or off for a scan.
///
/// The switch lives in `options_json`, next to every other scan option, because the runner
/// reads it back from the row rather than from the launch snapshot — a toggle flipped
/// mid-scan must win. Off removes the key rather than writing `false`, matching the Go
/// `omitempty` encoding so the stored JSON keeps round-tripping identically.
///
/// Returns `false` when the scan does not exist.
pub fn set_verify_secrets(store: &Store, scan_id: &str, on: bool) -> Result<bool> {
    let conn = store.db();
    let existing: Option<String> = conn
        .query_row(
            "SELECT options_json FROM scans WHERE id=?",
            [scan_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(existing) = existing else {
        return Ok(false);
    };

    let mut options: serde_json::Value =
        serde_json::from_str(&existing).unwrap_or_else(|_| serde_json::json!({}));
    if !options.is_object() {
        options = serde_json::json!({});
    }
    if on {
        options["verify_secrets"] = serde_json::json!(true);
    } else if let Some(map) = options.as_object_mut() {
        map.remove("verify_secrets");
    }

    let updated = conn.execute(
        "UPDATE scans SET options_json=? WHERE id=?",
        params![options.to_string(), scan_id],
    )?;
    Ok(updated > 0)
}

/// Replace a scan's nuclei findings and its summary.
///
/// One transaction: the summary on the scan row and the rows in `scan_nuclei` describe the
/// same pass, and a reader that sees one without the other either reports findings with no
/// counts or counts with no findings. The delete is unconditional because a re-run's
/// results are the new truth — a template that no longer matches must disappear, not linger
/// from the previous pass.
pub fn save_nuclei(
    store: &Store,
    scan_id: &str,
    summary: &NucleiSummary,
    rows: &[NucleiResultRow],
) -> Result<()> {
    let mut conn = store.db();
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE scans SET nuclei_json=? WHERE id=?",
        params![serde_json::to_string(summary)?, scan_id],
    )?;
    tx.execute("DELETE FROM scan_nuclei WHERE scan_id=?", [scan_id])?;
    for row in rows {
        tx.execute(
            "INSERT INTO scan_nuclei
               (scan_id, template_id, template, type, host, matched_at, matcher_name,
                extractor_results_json, ip, timestamp, curl_command, severity, tags_json,
                reference_json, description)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                scan_id,
                row.template_id,
                row.template_name,
                row.r#type,
                row.host,
                row.matched_at,
                row.matcher_name,
                serde_json::to_string(&row.extractor_results)?,
                row.ip,
                row.timestamp,
                row.curl_command,
                row.severity,
                serde_json::to_string(&row.tags)?,
                serde_json::to_string(&row.reference)?,
                row.description
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Insert evidence rows in one transaction.
///
/// Separate from `BatchWriter` for now: the batch writer's shared-transaction contract
/// is tested against five row kinds, and adding a sixth there is a change to that
/// contract rather than an addition to it. Recorded as debt in docs/RUST_PORT.md.
pub fn insert_evidence(
    store: &crate::store::Store,
    scan_id: &str,
    rows: &[EvidenceRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let tx = conn.transaction()?;
    for row in rows {
        tx.execute(
            "INSERT OR IGNORE INTO scan_evidence
               (scan_id, source, host, kind, url, path, method, status_code, title, detail,
                note, fetched_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            rusqlite::params![
                scan_id,
                row.source,
                row.host,
                row.kind,
                row.url,
                row.path,
                row.method,
                row.status_code,
                row.title,
                row.detail,
                row.note,
                row.fetched_at,
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// One auth-diff row, as stored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthDiffRow {
    pub host: String,
    pub url: String,
    pub method: String,
    pub auth_status: i64,
    pub unauth_status: i64,
    pub verdict: String,
    pub note: String,
    pub second_id: String,
}

/// Insert auth-diff rows in one transaction.
///
/// `INSERT OR IGNORE` against the primary key `(scan_id, host, method, url)`: replaying
/// the same skeleton twice is the same comparison, and a second row would double-count
/// the finding rather than add information.
pub fn insert_authdiff(
    store: &crate::store::Store,
    scan_id: &str,
    rows: &[AuthDiffRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let tx = conn.transaction()?;
    for row in rows {
        tx.execute(
            "INSERT OR IGNORE INTO scan_authdiff
               (scan_id, host, url, method, auth_status, unauth_status, verdict, note, second_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                scan_id,
                row.host,
                row.url,
                row.method,
                row.auth_status,
                row.unauth_status,
                row.verdict,
                row.note,
                row.second_id,
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn insert_findings_tx(
    tx: &Transaction<'_>,
    scan_id: &str,
    rows: &[FindingRow],
) -> Result<()> {
    let mut stmt = tx.prepare(
        "INSERT INTO scan_findings
  (scan_id, kind, severity, score, host, url, param, evidence, detail)
  VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id, kind, host, url, param, evidence) DO NOTHING",
    )?;
    for row in rows {
        stmt.execute(params![
            scan_id,
            row.kind,
            row.severity,
            row.score,
            row.host,
            row.url,
            row.param,
            row.evidence,
            row.detail,
        ])?;
    }
    Ok(())
}

// --- one-transaction wrappers -------------------------------------------

pub(crate) fn insert_urls_locked(store: &Store, scan_id: &str, rows: &[UrlRow]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let tx = conn.transaction()?;
    insert_urls_tx(&tx, scan_id, rows)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn insert_routes_locked(store: &Store, scan_id: &str, rows: &[UrlRow]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let tx = conn.transaction()?;
    insert_routes_tx(&tx, scan_id, rows)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn insert_params_locked(store: &Store, scan_id: &str, rows: &[ParamRow]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let tx = conn.transaction()?;
    insert_params_tx(&tx, scan_id, rows)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn insert_secrets_locked(
    store: &Store,
    scan_id: &str,
    rows: &[SecretRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let tx = conn.transaction()?;
    insert_secrets_tx(&tx, scan_id, rows)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn insert_findings_locked(
    store: &Store,
    scan_id: &str,
    rows: &[FindingRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut conn = store.db();
    let tx = conn.transaction()?;
    insert_findings_tx(&tx, scan_id, rows)?;
    tx.commit()?;
    Ok(())
}

// --- provenance helpers --------------------------------------------------

/// A row that already carries the two columns keeps them; the shape of the
/// source is only the fallback for a row written before the split.
fn split_source_of(row: &UrlRow) -> (String, String) {
    if !row.discovered_from.is_empty() || !row.found_in.is_empty() {
        return (row.discovered_from.clone(), row.found_in.clone());
    }
    split_source(&row.source)
}

/// A source that parses as an absolute http(s) URL is the file a route was read
/// from; anything else is a discovery label.
fn split_source(source: &str) -> (String, String) {
    if source.is_empty() {
        return (String::new(), String::new());
    }
    if is_absolute_url(source) {
        ("route-candidate".to_string(), source.to_string())
    } else {
        (source.to_string(), String::new())
    }
}

fn is_absolute_url(value: &str) -> bool {
    let rest = match value.strip_prefix("https://") {
        Some(rest) => rest,
        None => match value.strip_prefix("http://") {
            Some(rest) => rest,
            None => return false,
        },
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty()
}

fn secret_defaults(row: &SecretRow) -> (String, String, String, String, String) {
    let sink = if row.ast_sink_type.is_empty() {
        "BARE_LITERAL".to_string()
    } else {
        row.ast_sink_type.clone()
    };
    let meta = if row.token_meta_json.is_empty() {
        "{}".to_string()
    } else {
        row.token_meta_json.clone()
    };
    let policy = if row.policy_status.is_empty() {
        "UNCLASSIFIED".to_string()
    } else {
        row.policy_status.clone()
    };
    (
        sink,
        row.enclosing_symbol_path.clone(),
        row.webpack_module_id.clone(),
        meta,
        policy,
    )
}

/// Keeps the stored counter at least 1: a parameter is a fact the moment it is
/// extracted.
fn occurrence_count(n: u32) -> u32 {
    n.max(1)
}

// --- the buffered writer -------------------------------------------------

struct BatchInner {
    store: Store,
    scan_id: String,
    batch_size: usize,
    urls: Vec<UrlRow>,
    routes: Vec<UrlRow>,
    params: Vec<ParamRow>,
    secrets: Vec<SecretRow>,
    findings: Vec<FindingRow>,
    closed: bool,
}

impl BatchInner {
    fn is_empty(&self) -> bool {
        self.urls.is_empty()
            && self.routes.is_empty()
            && self.params.is_empty()
            && self.secrets.is_empty()
            && self.findings.is_empty()
    }

    fn clear(&mut self) {
        self.urls.clear();
        self.routes.clear();
        self.params.clear();
        self.secrets.clear();
        self.findings.clear();
    }
}

pub struct BatchWriter {
    inner: Arc<Mutex<BatchInner>>,
    wake: mpsc::Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl BatchWriter {
    pub fn new(
        store: Store,
        scan_id: impl Into<String>,
        batch_size: usize,
        flush_interval: Duration,
    ) -> Self {
        let batch_size = if batch_size == 0 {
            DEFAULT_BATCH_SIZE
        } else {
            batch_size
        };
        let flush_interval = if flush_interval.is_zero() {
            DEFAULT_FLUSH_INTERVAL
        } else {
            flush_interval
        };

        let inner = Arc::new(Mutex::new(BatchInner {
            store,
            scan_id: scan_id.into(),
            batch_size,
            urls: Vec::with_capacity(batch_size),
            routes: Vec::with_capacity(batch_size),
            params: Vec::with_capacity(batch_size),
            secrets: Vec::with_capacity(batch_size),
            findings: Vec::with_capacity(batch_size),
            closed: false,
        }));

        let (wake, rx) = mpsc::channel::<()>();
        let worker_inner = Arc::clone(&inner);
        let worker = std::thread::spawn(move || loop {
            match rx.recv_timeout(flush_interval) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let mut guard = worker_inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.closed {
                return;
            }
            if guard.is_empty() {
                continue;
            }
            // A flush failure leaves the rows buffered for the next tick, but it
            // must say so — a silent failure is how a broken secret insert hid
            // for days.
            if let Err(err) = flush_locked(&mut guard) {
                eprintln!(
                    "batch {}: flush failed (rows stay buffered for the next tick): {err:#}",
                    guard.scan_id
                );
            }
        });

        Self {
            inner,
            wake,
            worker: Some(worker),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BatchInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A closed writer drops the row and answers `Ok`, exactly as in Go: the
    /// caller is a crawl that is mid-teardown, and turning that into an error
    /// would fail a scan that succeeded.
    pub fn add_url(&self, row: UrlRow) -> Result<()> {
        let mut guard = self.lock();
        if guard.closed {
            return Ok(());
        }
        if row.kind == "route" {
            guard.routes.push(row);
        } else {
            guard.urls.push(row);
        }
        if guard.urls.len() + guard.routes.len() >= guard.batch_size {
            flush_locked(&mut guard)?;
        }
        Ok(())
    }

    pub fn add_param(&self, row: ParamRow) -> Result<()> {
        let mut guard = self.lock();
        if guard.closed {
            return Ok(());
        }
        guard.params.push(row);
        if guard.params.len() >= guard.batch_size {
            flush_locked(&mut guard)?;
        }
        Ok(())
    }

    pub fn add_secret(&self, row: SecretRow) -> Result<()> {
        let mut guard = self.lock();
        if guard.closed {
            return Ok(());
        }
        guard.secrets.push(row);
        if guard.secrets.len() >= guard.batch_size {
            flush_locked(&mut guard)?;
        }
        Ok(())
    }

    pub fn add_finding(&self, row: FindingRow) -> Result<()> {
        let mut guard = self.lock();
        if guard.closed {
            return Ok(());
        }
        guard.findings.push(row);
        if guard.findings.len() >= guard.batch_size {
            flush_locked(&mut guard)?;
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<()> {
        let mut guard = self.lock();
        flush_locked(&mut guard)
    }

    /// Flush, then stop the timer. The flush happens first on purpose: a closed
    /// writer refuses to flush, and the other order dropped every buffered row.
    pub fn close(&mut self) -> Result<()> {
        let result = {
            let mut guard = self.lock();
            if guard.closed {
                return Ok(());
            }
            let result = flush_locked(&mut guard);
            guard.closed = true;
            result
        };

        let _ = self.wake.send(());
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        result
    }

    /// Buffered row count, for tests and for the run summary.
    pub fn pending(&self) -> usize {
        let guard = self.lock();
        guard.urls.len()
            + guard.routes.len()
            + guard.params.len()
            + guard.secrets.len()
            + guard.findings.len()
    }
}

impl Drop for BatchWriter {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn flush_locked(inner: &mut BatchInner) -> Result<()> {
    if inner.closed {
        return Ok(());
    }
    if inner.is_empty() {
        return Ok(());
    }

    match flush_shared(inner) {
        Ok(()) => {
            inner.clear();
            Ok(())
        }
        Err(err) => {
            eprintln!(
                "batch {}: shared flush failed ({err:#}); retrying per kind",
                inner.scan_id
            );
            let mut first_err = Some(err);

            let outcome = insert_urls_locked(&inner.store, &inner.scan_id, &inner.urls);
            match outcome {
                Ok(()) => inner.urls.clear(),
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }

            let outcome = insert_routes_locked(&inner.store, &inner.scan_id, &inner.routes);
            match outcome {
                Ok(()) => inner.routes.clear(),
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }

            let outcome = insert_params_locked(&inner.store, &inner.scan_id, &inner.params);
            match outcome {
                Ok(()) => inner.params.clear(),
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }

            let outcome = insert_secrets_locked(&inner.store, &inner.scan_id, &inner.secrets);
            match outcome {
                Ok(()) => inner.secrets.clear(),
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }

            let outcome = insert_findings_locked(&inner.store, &inner.scan_id, &inner.findings);
            match outcome {
                Ok(()) => inner.findings.clear(),
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }

            match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }
    }
}

fn flush_shared(inner: &BatchInner) -> Result<()> {
    let mut conn = inner.store.db();
    let tx = conn.transaction()?;
    insert_urls_tx(&tx, &inner.scan_id, &inner.urls)?;
    insert_routes_tx(&tx, &inner.scan_id, &inner.routes)?;
    insert_params_tx(&tx, &inner.scan_id, &inner.params)?;
    insert_secrets_tx(&tx, &inner.scan_id, &inner.secrets)?;
    insert_findings_tx(&tx, &inner.scan_id, &inner.findings)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn writer(store: &Store) -> BatchWriter {
        BatchWriter::new(
            store.clone(),
            "s1",
            100,
            Duration::from_secs(30), // long enough that only explicit calls flush
        )
    }

    fn secret(value: &str) -> SecretRow {
        SecretRow {
            r#type: "openai_api_key".to_string(),
            value: value.to_string(),
            severity: "high".to_string(),
            description: "test".to_string(),
            source_url: "https://a.test/app.js".to_string(),
            ..SecretRow::default()
        }
    }

    #[test]
    fn the_verify_switch_round_trips_through_options_json() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json)
                 VALUES ('s1','a.test','done','2026-01-01T00:00:00Z','{\"auth_diff\":true}')",
                [],
            )
            .expect("scan");

        assert!(set_verify_secrets(&store, "s1", true).expect("on"));
        let raw: String = store
            .db()
            .query_row("SELECT options_json FROM scans WHERE id='s1'", [], |row| {
                row.get(0)
            })
            .expect("raw");
        assert!(raw.contains("\"verify_secrets\":true"), "{raw}");
        assert!(
            raw.contains("\"auth_diff\":true"),
            "an unrelated option must survive the toggle: {raw}"
        );

        assert!(set_verify_secrets(&store, "s1", false).expect("off"));
        let raw: String = store
            .db()
            .query_row("SELECT options_json FROM scans WHERE id='s1'", [], |row| {
                row.get(0)
            })
            .expect("raw");
        assert!(
            !raw.contains("verify_secrets"),
            "off removes the key, matching the Go omitempty encoding: {raw}"
        );

        assert!(
            !set_verify_secrets(&store, "missing", true).expect("missing"),
            "an unknown scan is reported, not created"
        );
    }

    #[test]
    fn a_failed_flush_keeps_the_rows_buffered() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json) VALUES ('s1','a.test','crawling','2026-01-01T00:00:00Z','{}')",
                [],
            )
            .expect("scan");

        let mut writer = writer(&store);
        // Break the secrets table so the insert fails at prepare time — the
        // failure mode the Go comment describes ("failed at prepare time for
        // days").
        store
            .db()
            .execute("DROP TABLE scan_secrets", [])
            .expect("drop");

        writer.add_secret(secret("sk-a")).expect("buffered");
        let err = writer.flush().expect_err("flush must fail");
        assert!(!err.to_string().is_empty());
        assert_eq!(
            writer.pending(),
            1,
            "a failed insert must not clear the buffer"
        );

        // Closing still refuses to drop the error on the floor.
        let err = writer.close().expect_err("close reports the flush failure");
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn closed_writer_drops_rows_without_an_error() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let mut writer = writer(&store);
        writer.close().expect("close");
        writer.add_secret(secret("sk-a")).expect("dropped quietly");
        assert_eq!(writer.pending(), 0);
    }
}
