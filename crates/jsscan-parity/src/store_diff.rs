//! `store-diff` — compare two copies of the scan store.
//!
//! The store is the compatibility contract: 65 existing scans, 21 tables, and a
//! migration path that must produce the same schema from the same input. This
//! command answers two questions at once and refuses to guess at either:
//!
//! 1. Do the two databases have the same tables and the same column shapes?
//! 2. Do they hold the same rows, ignoring only the columns the caller names?
//!
//! Rows are compared as ordered multisets of formatted values, not by `rowid`:
//! a port that inserts the same rows in a different order is not a difference,
//! but a port that inserts a different number of them is.

use std::collections::BTreeSet;
use std::process::ExitCode;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

#[derive(clap::Args)]
pub struct Args {
    /// Store copy produced by the Go implementation.
    pub left: String,
    /// Store copy produced by the Rust implementation.
    pub right: String,
    /// Comma-separated columns to blank before comparing (e.g. created_at).
    #[arg(long, value_delimiter = ',')]
    pub ignore: Vec<String>,
    /// Restrict the comparison to these tables (default: every table).
    ///
    /// A phase only needs to compare the tables it can touch; the full store
    /// takes minutes on a 900 MB copy.
    #[arg(long, value_delimiter = ',')]
    pub tables: Vec<String>,
    /// Maximum differing rows printed per table.
    #[arg(long, default_value_t = 20)]
    pub max_rows: usize,
}

pub fn run(args: &Args) -> ExitCode {
    match compare(args) {
        Ok(report) => {
            for line in &report.lines {
                println!("{line}");
            }
            if report.same {
                println!("no differences");
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("store-diff: {err:#}");
            ExitCode::from(2)
        }
    }
}

pub struct Report {
    pub same: bool,
    pub lines: Vec<String>,
}

fn open(path: &str) -> anyhow::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok(conn)
}

pub fn compare(args: &Args) -> anyhow::Result<Report> {
    let left = open(&args.left)?;
    let right = open(&args.right)?;
    let left_tables = tables(&left)?;
    let right_tables = tables(&right)?;

    let mut lines = Vec::new();
    let mut same = true;

    let filter: BTreeSet<String> = args
        .tables
        .iter()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
    let wanted = |table: &String| filter.is_empty() || filter.contains(table);

    for table in left_tables.difference(&right_tables).filter(|t| wanted(t)) {
        lines.push(format!("only in left:  {table}"));
        same = false;
    }
    for table in right_tables.difference(&left_tables).filter(|t| wanted(t)) {
        lines.push(format!("only in right: {table}"));
        same = false;
    }
    for table in left_tables
        .intersection(&right_tables)
        .filter(|t| wanted(t))
    {
        if !diff_table(&left, &right, table, args, &mut lines)? {
            same = false;
        }
    }

    Ok(Report { same, lines })
}

fn tables(conn: &Connection) -> anyhow::Result<BTreeSet<String>> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master \
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut out = BTreeSet::new();
    for row in rows {
        out.insert(row?);
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Column {
    name: String,
    declared_type: String,
    not_null: bool,
    primary_key: i64,
}

fn columns(conn: &Connection, table: &str) -> anyhow::Result<Vec<Column>> {
    let mut stmt =
        conn.prepare("SELECT name, type, \"notnull\", pk FROM pragma_table_info(?1) ORDER BY cid")?;
    let rows = stmt.query_map([table], |row| {
        Ok(Column {
            name: row.get(0)?,
            declared_type: row.get(1)?,
            not_null: row.get::<_, i64>(2)? != 0,
            primary_key: row.get(3)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn diff_table(
    left: &Connection,
    right: &Connection,
    table: &str,
    args: &Args,
    lines: &mut Vec<String>,
) -> anyhow::Result<bool> {
    let left_columns = columns(left, table)?;
    let right_columns = columns(right, table)?;
    if left_columns != right_columns {
        lines.push(format!("[{table}] schema differs"));
        lines.push(format!("  left:  {left_columns:?}"));
        lines.push(format!("  right: {right_columns:?}"));
        return Ok(false);
    }

    let ignore: BTreeSet<String> = args
        .ignore
        .iter()
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();

    let left_rows = dump(left, table, &left_columns, &ignore)?;
    let right_rows = dump(right, table, &right_columns, &ignore)?;
    if left_rows == right_rows {
        return Ok(true);
    }

    lines.push(format!(
        "[{table}] {} rows left, {} rows right",
        left_rows.len(),
        right_rows.len()
    ));

    let left_set: BTreeSet<&Vec<String>> = left_rows.iter().collect();
    let right_set: BTreeSet<&Vec<String>> = right_rows.iter().collect();

    for row in left_set.difference(&right_set).take(args.max_rows) {
        lines.push(format!("  < {}", print_row(row)));
    }
    for row in right_set.difference(&left_set).take(args.max_rows) {
        lines.push(format!("  > {}", print_row(row)));
    }
    Ok(false)
}

fn dump(
    conn: &Connection,
    table: &str,
    columns: &[Column],
    ignore: &BTreeSet<String>,
) -> anyhow::Result<Vec<Vec<String>>> {
    let sql = format!("SELECT * FROM \"{}\"", table.replace('"', "\"\""));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;

    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut values = Vec::with_capacity(columns.len());
        for (index, column) in columns.iter().enumerate() {
            let value = if ignore.contains(&column.name.to_ascii_lowercase()) {
                "<ignored>".to_string()
            } else {
                match row.get_ref(index)? {
                    ValueRef::Null => "NULL".to_string(),
                    ValueRef::Integer(number) => number.to_string(),
                    ValueRef::Real(number) => format!("{number}"),
                    ValueRef::Text(bytes) => escape_bytes(bytes),
                    ValueRef::Blob(bytes) => {
                        let mut hex = String::with_capacity(bytes.len() * 2);
                        for byte in bytes {
                            hex.push_str(&format!("{byte:02x}"));
                        }
                        format!("x'{hex}'")
                    }
                }
            };
            values.push(value);
        }
        out.push(values);
    }
    out.sort();
    Ok(out)
}

/// Render TEXT byte-exactly.
///
/// SQLite TEXT is bytes and the live store contains values that are not valid
/// UTF-8 (one finding, 75 secret contexts — Go truncated a JS snippet at a byte
/// boundary). A lossy conversion would make this tool blind to exactly the kind
/// of difference it exists to find, so invalid bytes are escaped as `\xNN`
/// rather than replaced.
fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                push_escaped(valid, &mut out);
                return out;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                let (valid, tail) = rest.split_at(valid_len);
                // split_at is on a valid boundary, so this cannot fail.
                push_escaped(&String::from_utf8_lossy(valid), &mut out);
                let bad_len = err.error_len().unwrap_or(tail.len()).max(1);
                for byte in &tail[..bad_len.min(tail.len())] {
                    out.push_str(&format!("\\x{byte:02x}"));
                }
                rest = &tail[bad_len.min(tail.len())..];
                if rest.is_empty() {
                    return out;
                }
            }
        }
    }
}

fn push_escaped(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
}

fn print_row(row: &[String]) -> String {
    const FIELD_LIMIT: usize = 80;
    let mut out = String::new();
    for (index, field) in row.iter().enumerate() {
        if index > 0 {
            out.push_str(" | ");
        }
        if field.chars().count() > FIELD_LIMIT {
            let clipped: String = field.chars().take(FIELD_LIMIT).collect();
            out.push_str(&clipped);
            out.push('…');
        } else {
            out.push_str(field);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn seed(path: &std::path::Path, rows: &[(&str, &str)]) {
        let conn = Connection::open(path).expect("open");
        conn.execute_batch(
            "CREATE TABLE scans (id TEXT PRIMARY KEY, domain TEXT NOT NULL, created_at TEXT NOT NULL);\
             CREATE TABLE scan_hosts (scan_id TEXT NOT NULL, host TEXT NOT NULL, code INTEGER NOT NULL DEFAULT 0);",
        )
        .expect("schema");
        for (id, domain) in rows {
            conn.execute(
                "INSERT INTO scans (id, domain, created_at) VALUES (?1, ?2, '2026-01-01T00:00:00Z')",
                rusqlite::params![id, domain],
            )
            .expect("insert");
        }
    }

    fn args(left: &std::path::Path, right: &std::path::Path) -> Args {
        Args {
            left: left.display().to_string(),
            right: right.display().to_string(),
            ignore: Vec::new(),
            tables: Vec::new(),
            max_rows: 20,
        }
    }

    #[test]
    fn identical_stores_report_no_differences() {
        let dir = TestDir::new();
        let left = dir.path().join("left.db");
        let right = dir.path().join("right.db");
        seed(&left, &[("a", "example.com"), ("b", "example.org")]);
        seed(&right, &[("a", "example.com"), ("b", "example.org")]);

        let report = compare(&args(&left, &right)).expect("compare");
        assert!(report.same, "lines: {:?}", report.lines);
        assert!(report.lines.is_empty());
    }

    #[test]
    fn a_changed_row_is_reported() {
        let dir = TestDir::new();
        let left = dir.path().join("left.db");
        let right = dir.path().join("right.db");
        seed(&left, &[("a", "example.com")]);
        seed(&right, &[("a", "example.net")]);

        let report = compare(&args(&left, &right)).expect("compare");
        assert!(!report.same);
        let text = report.lines.join("\n");
        assert!(text.contains("[scans]"), "{text}");
        assert!(text.contains("example.com"), "{text}");
        assert!(text.contains("example.net"), "{text}");
    }

    #[test]
    fn a_missing_row_is_reported_even_when_the_other_table_matches() {
        let dir = TestDir::new();
        let left = dir.path().join("left.db");
        let right = dir.path().join("right.db");
        seed(&left, &[("a", "example.com"), ("b", "example.org")]);
        seed(&right, &[("a", "example.com")]);

        let report = compare(&args(&left, &right)).expect("compare");
        assert!(!report.same);
        assert!(report
            .lines
            .join("\n")
            .contains("2 rows left, 1 rows right"));
    }

    #[test]
    fn ignored_columns_do_not_count_as_a_difference() {
        let dir = TestDir::new();
        let left = dir.path().join("left.db");
        let right = dir.path().join("right.db");
        seed(&left, &[("a", "example.com")]);
        seed(&right, &[("a", "example.com")]);

        let conn = Connection::open(&right).expect("open");
        conn.execute("UPDATE scans SET created_at = '2026-02-02T00:00:00Z'", [])
            .expect("update");
        drop(conn);

        let plain = compare(&args(&left, &right)).expect("compare");
        assert!(
            !plain.same,
            "created_at differs, so the plain diff must fail"
        );

        let mut ignoring = args(&left, &right);
        ignoring.ignore = vec!["created_at".to_string()];
        let ignored = compare(&ignoring).expect("compare");
        assert!(ignored.same, "lines: {:?}", ignored.lines);
    }

    #[test]
    fn missing_table_is_named() {
        let dir = TestDir::new();
        let left = dir.path().join("left.db");
        let right = dir.path().join("right.db");
        seed(&left, &[("a", "example.com")]);
        seed(&right, &[("a", "example.com")]);

        let conn = Connection::open(&right).expect("open");
        conn.execute("DROP TABLE scan_hosts", []).expect("drop");
        drop(conn);

        let report = compare(&args(&left, &right)).expect("compare");
        assert!(!report.same);
        assert!(report
            .lines
            .iter()
            .any(|line| line.contains("only in left:  scan_hosts")));
    }

    #[test]
    fn table_filter_skips_everything_else() {
        let dir = TestDir::new();
        let left = dir.path().join("left.db");
        let right = dir.path().join("right.db");
        seed(&left, &[("a", "example.com")]);
        seed(&right, &[("a", "example.net")]);

        let mut scoped = args(&left, &right);
        scoped.tables = vec!["scan_hosts".to_string()];
        let report = compare(&scoped).expect("compare");
        assert!(
            report.same,
            "a filter that excludes the differing table must report equality: {:?}",
            report.lines
        );
    }

    #[test]
    fn text_is_compared_byte_exactly() {
        // A lossy comparison would call these two values equal, and the live
        // store really does contain the first one.
        assert_ne!(
            escape_bytes(b"a\xffb"),
            escape_bytes("a\u{fffd}b".as_bytes()),
            "invalid UTF-8 must not compare equal to its replacement character"
        );
        assert_eq!(escape_bytes(b"a\xffb"), "a\\xffb");
        assert_eq!(escape_bytes("line\n".as_bytes()), "line\\n");
        assert_eq!(escape_bytes("ń".as_bytes()), "ń");
    }
}
