//! The migration path, ported from `internal/platform/store_migrate.go`.
//!
//! It runs in full on every open. There is no version table and no ordering
//! guarantee beyond the statements themselves: idempotency comes from
//! `IF NOT EXISTS`, from swallowed duplicate-column errors, and from four
//! capability probes that short-circuit a table rebuild once it has happened.
//!
//! Two behaviours here look like bugs and are kept on purpose:
//!
//! - `ALTER TABLE ... ADD COLUMN` failures are discarded. On a fresh database
//!   every one of them fails, because the column is already in the `CREATE`.
//! - `migrate_url_rows` drops the table and recreates only the plain index, so
//!   the `lower(kind)` expression index is missing for the rest of that process.
//!   It comes back on the next open.
//!
//! Both are recorded in `docs/RUST_PORT.md`. A port that silently improved them
//! would make the Phase 1 schema diff fail and would hide the real question:
//! does the Rust store produce the same database as the Go one?

use anyhow::{Context, Result};
use rusqlite::Connection;

use crate::schema;

/// Older ledger rows predate `context_tokens`; their note records the value.
fn backfill_assistant_context(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare(
        "SELECT id, note FROM engagement_assistant_runs
         WHERE context_tokens=0 AND note LIKE '%context tokens compiled locally%'",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    for (id, note) in rows {
        let Some((head, _)) = note.split_once(" context tokens compiled locally") else {
            continue;
        };
        let Some(number) = head.rsplit(|c: char| !c.is_ascii_digit()).next() else {
            continue;
        };
        let Ok(tokens) = number.parse::<i64>() else {
            continue;
        };
        conn.execute(
            "UPDATE engagement_assistant_runs SET context_tokens=?1 WHERE id=?2",
            rusqlite::params![tokens, id],
        )?;
    }
    Ok(())
}

/// Apply the whole schema. Safe to call on every open.
pub fn migrate(conn: &mut Connection) -> Result<()> {
    conn.execute_batch(schema::SCHEMA)
        .context("apply base schema")?;

    // Older stores may lack these; a duplicate-column error is expected and
    // ignored, exactly as in the Go original.
    for statement in schema::ADDED_COLUMNS {
        let _ = conn.execute(statement, []);
    }

    // Ledger rows written before the context column existed still carry the
    // compiled size in their note. Recover it so totals are not understated.
    backfill_assistant_context(conn)?;

    // Split the two vocabularies that `source` used to hold. The WHERE clause is
    // what makes it idempotent.
    let _ = conn.execute(schema::SPLIT_SOURCE, []);

    for statement in schema::LATE_TABLES {
        let _ = conn.execute(statement, []);
    }

    // A parameter is a fact about an endpoint, not only about the script that
    // named it: `id` in /users/:id and `id` in /orders/:id were one row, so the
    // second endpoint's parameter was silently dropped. The key must carry the
    // endpoint; SQLite cannot alter a primary key, so the table is rebuilt once.
    migrate_params_primary_key(conn)?;
    // The binding table's key gains ref_url so two importers of one symbol are
    // two rows.
    migrate_module_exports_pk(conn)?;
    // net_ports keyed on (run_id, ip, port), so a UDP answer overwrote the TCP
    // answer on the same number. UDP discovery needs the protocol in the key.
    migrate_net_ports_pk(conn)?;
    migrate_url_rows(conn)?;
    migrate_secret_rows(conn)?;

    // Host-level findings (header, cookie, jwt, waf) are the same fact repeated
    // for every crawled URL on a host. The read path collapses them in memory,
    // but new rows kept piling up on every rescan; this partial index covers
    // exactly the rows whose URL column is intentionally left empty. Per-URL
    // findings keep their URL in the key and are untouched. Like the Go
    // migration, a failure (for example pre-existing duplicates) is ignored:
    // the table's own primary key still dedupes writes.
    let _ = conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_signals_host_dedup
         ON scan_findings(scan_id, kind, host, param, evidence)
         WHERE url = ''",
        [],
    );
    Ok(())
}

#[derive(Debug, Clone)]
struct ColumnInfo {
    name: String,
    primary_key: i64,
}

fn table_info(conn: &Connection, table: &str) -> Result<Vec<ColumnInfo>> {
    let mut stmt = conn.prepare("SELECT name, pk FROM pragma_table_info(?1)")?;
    let rows = stmt.query_map([table], |row| {
        Ok(ColumnInfo {
            name: row.get(0)?,
            primary_key: row.get(1)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn primary_key_count(columns: &[ColumnInfo]) -> usize {
    columns
        .iter()
        .filter(|column| column.primary_key > 0)
        .count()
}

fn has_column(columns: &[ColumnInfo], name: &str) -> bool {
    columns.iter().any(|column| column.name == name)
}

/// Reports whether `endpoint` is already part of the primary key.
///
/// A read failure answers `true`: a migration must not run on a guess.
fn params_pk_has_endpoint(conn: &Connection) -> bool {
    match table_info(conn, "scan_params") {
        Err(_) => true,
        Ok(columns) => columns
            .iter()
            .find(|column| column.name == "endpoint")
            .map(|column| column.primary_key > 0)
            .unwrap_or(true),
    }
}

fn migrate_params_primary_key(conn: &mut Connection) -> Result<()> {
    if params_pk_has_endpoint(conn) {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute(
        r#"CREATE TABLE scan_params_pk_migration (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  param_name TEXT NOT NULL,
  source_url TEXT NOT NULL DEFAULT '',
  param_type TEXT NOT NULL DEFAULT '',
  http_method TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  body_shape TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT '',
  bound INTEGER NOT NULL DEFAULT 0,
  value_kind TEXT NOT NULL DEFAULT '',
  occurrences INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (scan_id, host, param_name, source_url, endpoint)
)"#,
        [],
    )?;
    tx.execute(
        r#"INSERT OR IGNORE INTO scan_params_pk_migration
  (scan_id, host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences)
  SELECT scan_id, host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences FROM scan_params"#,
        [],
    )?;
    tx.execute("DROP TABLE scan_params", [])?;
    tx.execute(
        "ALTER TABLE scan_params_pk_migration RENAME TO scan_params",
        [],
    )?;
    tx.execute(
        "CREATE INDEX IF NOT EXISTS idx_scan_params_scan_id ON scan_params(scan_id)",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

/// Reports whether `ref_url` is part of the primary key. A read failure answers
/// `true`, for the same reason as `params_pk_has_endpoint`.
fn module_exports_pk_has_ref(conn: &Connection) -> bool {
    match table_info(conn, "scan_module_exports") {
        Err(_) => true,
        Ok(columns) => columns
            .iter()
            .find(|column| column.name == "ref_url")
            .map(|column| column.primary_key > 0)
            .unwrap_or(true),
    }
}

fn migrate_module_exports_pk(conn: &mut Connection) -> Result<()> {
    if module_exports_pk_has_ref(conn) {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute(
        r#"CREATE TABLE scan_module_exports_new (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  source_url TEXT NOT NULL,
  module_id TEXT NOT NULL,
  exported_symbol TEXT NOT NULL,
  ref_url TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, source_url, module_id, exported_symbol, ref_url)
)"#,
        [],
    )?;
    tx.execute(
        r#"INSERT OR IGNORE INTO scan_module_exports_new
  (scan_id, host, source_url, module_id, exported_symbol, ref_url)
  SELECT scan_id, host, source_url, module_id, exported_symbol, ref_url FROM scan_module_exports"#,
        [],
    )?;
    tx.execute("DROP TABLE scan_module_exports", [])?;
    tx.execute(
        "ALTER TABLE scan_module_exports_new RENAME TO scan_module_exports",
        [],
    )?;
    tx.commit()?;
    Ok(())
}

/// Reports whether `proto` is part of the net_ports primary key. A read failure
/// answers `true`, so a migration never runs on a guess.
fn net_ports_pk_has_proto(conn: &Connection) -> bool {
    match table_info(conn, "net_ports") {
        Err(_) => true,
        Ok(columns) => columns
            .iter()
            .find(|column| column.name == "proto")
            .map(|column| column.primary_key > 0)
            .unwrap_or(true),
    }
}

/// Rebuilds `net_ports` with the protocol in the key. The old key was
/// `(run_id, ip, port)`, so once UDP discovery landed a UDP answer and a TCP
/// answer on the same port number were one row and the second write won.
fn migrate_net_ports_pk(conn: &mut Connection) -> Result<()> {
    if net_ports_pk_has_proto(conn) {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute(
        r#"CREATE TABLE net_ports_pk_migration (
  run_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  proto TEXT NOT NULL DEFAULT 'tcp',
  state TEXT NOT NULL DEFAULT 'open',
  service TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  extrainfo TEXT NOT NULL DEFAULT '',
  cpe TEXT NOT NULL DEFAULT '',
  tunnel TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  tls_subject TEXT NOT NULL DEFAULT '',
  tls_issuer TEXT NOT NULL DEFAULT '',
  tls_not_after TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (run_id, ip, port, proto)
)"#,
        [],
    )?;
    tx.execute(
        r#"INSERT OR IGNORE INTO net_ports_pk_migration
  (run_id, ip, port, proto, state, service, product, version, extrainfo, cpe,
   tunnel, method, tls_subject, tls_issuer, tls_not_after)
  SELECT run_id, ip, port, proto, state, service, product, version, extrainfo, cpe,
         tunnel, method, tls_subject, tls_issuer, tls_not_after FROM net_ports"#,
        [],
    )?;
    tx.execute("DROP TABLE net_ports", [])?;
    tx.execute("ALTER TABLE net_ports_pk_migration RENAME TO net_ports", [])?;
    tx.commit()?;
    Ok(())
}

/// Re-keys the secret table from (scan, type, value, source) to
/// (scan, type, value), so a value found in forty files is one row with an
/// occurrence count rather than forty rows.
///
/// The rows are the evidence and the values are never dropped: the first
/// occurrence keeps its context and its file, and the count records the rest.
fn migrate_secret_rows(conn: &mut Connection) -> Result<()> {
    let columns = table_info(conn, "scan_secrets")?;
    // Already re-keyed, and the counter is there.
    if primary_key_count(&columns) == 3 && has_column(&columns, "occurrences") {
        return Ok(());
    }

    let tx = conn.transaction()?;
    tx.execute(
        r#"
CREATE TABLE scan_secrets_v2 (
  scan_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
  context TEXT NOT NULL DEFAULT '', source_url TEXT NOT NULL DEFAULT '',
  line_number INTEGER NOT NULL DEFAULT 0, severity TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', entropy REAL NOT NULL DEFAULT 0,
  confidence TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  occurrences INTEGER NOT NULL DEFAULT 1,
  ast_sink_type TEXT NOT NULL DEFAULT 'BARE_LITERAL',
  enclosing_symbol_path TEXT NOT NULL DEFAULT '',
  webpack_module_id TEXT NOT NULL DEFAULT '',
  token_meta_json TEXT NOT NULL DEFAULT '{}',
  policy_status TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
  verified INTEGER, verify_detail TEXT NOT NULL DEFAULT '',
  domain_count INTEGER NOT NULL DEFAULT 0,
  judge_verdict TEXT NOT NULL DEFAULT '', judge_reason TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, type, value)
)"#,
        [],
    )
    .context("create v2 secrets table")?;

    // The triage columns were added by ALTER statements, so an old table may not
    // have all of them; the copy names each one and falls back to its default.
    let pick = |name: &str, default: &str| {
        if has_column(&columns, name) {
            name.to_string()
        } else {
            default.to_string()
        }
    };
    // One grouped pass: the first row of each (scan, type, value) is kept — the
    // rowid join picks it — and the group's size is the occurrence count.
    let copy_sql = format!(
        r#"
INSERT INTO scan_secrets_v2
  (scan_id,type,value,context,source_url,line_number,severity,description,entropy,confidence,note,
   occurrences,ast_sink_type,enclosing_symbol_path,webpack_module_id,token_meta_json,policy_status,verified,verify_detail,domain_count,judge_verdict,judge_reason)
SELECT s.scan_id,s.type,s.value,s.context,s.source_url,s.line_number,s.severity,s.description,s.entropy,s.confidence,s.note,
       g.occ,
       {ast},{path},{module},{meta},{policy},{verified},{detail},{domain},{judge_verdict},{judge_reason}
  FROM (SELECT scan_id,type,value, MIN(rowid) AS keep_rowid, COUNT(*) AS occ
          FROM scan_secrets GROUP BY scan_id,type,value) g
  JOIN scan_secrets s ON s.rowid = g.keep_rowid"#,
        ast = pick("ast_sink_type", "'BARE_LITERAL'"),
        path = pick("enclosing_symbol_path", "''"),
        module = pick("webpack_module_id", "''"),
        meta = pick("token_meta_json", "'{}'"),
        policy = pick("policy_status", "'UNCLASSIFIED'"),
        verified = pick("verified", "NULL"),
        detail = pick("verify_detail", "''"),
        domain = pick("domain_count", "0"),
        judge_verdict = pick("judge_verdict", "''"),
        judge_reason = pick("judge_reason", "''"),
    );
    tx.execute(&copy_sql, []).context("copy secrets")?;
    tx.execute("DROP TABLE scan_secrets", [])
        .context("drop old secrets table")?;
    tx.execute("ALTER TABLE scan_secrets_v2 RENAME TO scan_secrets", [])
        .context("rename secrets table")?;
    tx.execute(
        "CREATE INDEX idx_scan_secrets_scan_id ON scan_secrets(scan_id)",
        [],
    )
    .context("create secrets index")?;
    tx.commit()?;
    Ok(())
}

fn migrate_url_rows(conn: &mut Connection) -> Result<()> {
    let columns = table_info(conn, "scan_urls")?;
    if has_column(&columns, "method")
        && has_column(&columns, "candidate_type")
        && has_column(&columns, "unverified")
        && primary_key_count(&columns) == 4
    {
        return Ok(());
    }

    let pick = |name: &str, default: &str| {
        if has_column(&columns, name) {
            name.to_string()
        } else {
            default.to_string()
        }
    };
    let method = pick("method", "''");
    let candidate_type = pick("candidate_type", "''");
    let unverified = pick("unverified", "0");
    let ws_status = pick("ws_status", "''");

    let tx = conn.transaction()?;
    tx.execute(
        r#"
CREATE TABLE scan_urls_v2 (
  scan_id TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0, content_type TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '', candidate_type TEXT NOT NULL DEFAULT '',
  unverified INTEGER NOT NULL DEFAULT 0, ws_status TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, url, kind)
)"#,
        [],
    )
    .context("create v2 table")?;

    let copy_sql = format!(
        r#"
INSERT OR IGNORE INTO scan_urls_v2
  (scan_id,host,url,status_code,content_type,title,kind,source,method,candidate_type,unverified,ws_status)
SELECT scan_id,host,url,status_code,content_type,title,kind,source,{method},{candidate_type},{unverified},{ws} FROM scan_urls"#,
        method = method,
        candidate_type = candidate_type,
        unverified = unverified,
        ws = ws_status,
    );
    tx.execute(&copy_sql, []).context("copy data")?;
    tx.execute("DROP TABLE scan_urls", [])
        .context("drop old table")?;
    tx.execute("ALTER TABLE scan_urls_v2 RENAME TO scan_urls", [])
        .context("rename table")?;
    tx.execute(
        "CREATE INDEX idx_scan_urls_host_url ON scan_urls(scan_id, host, url)",
        [],
    )
    .context("create index")?;
    tx.commit()?;
    Ok(())
}
