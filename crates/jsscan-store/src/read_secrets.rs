//! Reading secrets: the row list, the verification verdict counts, and the
//! value-level rollup.
//!
//! Ported from `loadSecrets`, `SecretVerdictCounts` and `SecretRollup` in
//! `internal/platform/store_secrets.go`.
//!
//! Three rules from the Go side are load-bearing here:
//!
//! - **Values are never masked.** A reader must be able to copy a value into a
//!   provider checker; masking is a reporting decision, not a storage one.
//! - **`verified` is tri-state.** `NULL` means never actively checked, and it is
//!   not the same as "checked and not confirmed" — the verdict counts keep the
//!   three apart and the JSON omits the field when unknown.
//! - **The rollup counts distinct values, not rows.** A key found in forty
//!   bundles is one finding seen forty times, and `places` is where that shows.

use anyhow::Result;
use jsscan_core::model::{SecretRow, SecretValueRollup};

use crate::store::Store;
use crate::text::read_text;

/// Every stored secret row for a scan, ordered as the Go reader orders them.
pub fn load_secrets(store: &Store, scan_id: &str) -> Result<Vec<SecretRow>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(
        "SELECT type, value, context, source_url, line_number, severity, description, entropy,
                confidence, note, verified, verify_detail, ast_sink_type, enclosing_symbol_path,
                webpack_module_id, token_meta_json, policy_status, occurrences, domain_count
         FROM scan_secrets WHERE scan_id=? ORDER BY severity DESC, type, domain_count",
    )?;

    let rows = stmt.query_map([scan_id], |row| {
        let verified: Option<i64> = row.get(10)?;
        Ok(SecretRow {
            r#type: read_text(row, 0)?,
            value: read_text(row, 1)?,
            context: read_text(row, 2)?,
            source_url: read_text(row, 3)?,
            line_number: row.get::<_, i64>(4)?.max(0) as u32,
            severity: read_text(row, 5)?,
            description: read_text(row, 6)?,
            entropy: row.get(7)?,
            confidence: read_text(row, 8)?,
            note: read_text(row, 9)?,
            verified: verified.map(|value| value != 0),
            verify_detail: read_text(row, 11)?,
            ast_sink_type: read_text(row, 12)?,
            enclosing_symbol_path: read_text(row, 13)?,
            webpack_module_id: read_text(row, 14)?,
            token_meta_json: read_text(row, 15)?,
            policy_status: read_text(row, 16)?,
            occurrences: row.get::<_, i64>(17)?.max(0) as u32,
            domain_count: row.get::<_, i64>(18)?.max(0) as u32,
            ..SecretRow::default()
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        let mut secret = row?;
        // A value seen on five or more unrelated domains is a tracking token or
        // shared config, not a per-target secret — demote the display severity.
        // The stored row keeps its verdict; this is read-time presentation.
        if secret.domain_count >= 5
            && (secret.r#type == "high_entropy_string" || secret.r#type == "credential_in_url")
        {
            secret.severity = "info".to_string();
        }
        out.push(secret);
    }
    Ok(out)
}

/// `(checked, live, not_confirmed)` for a scan's stored secrets.
///
/// One query: the verify response used to load every row just to count three
/// numbers. `NULL` stays `NULL` — an unchecked type is not "not confirmed".
pub fn secret_verdict_counts(store: &Store, scan_id: &str) -> Result<(i64, i64, i64)> {
    let conn = store.read_db();
    let counts = conn.query_row(
        "SELECT COALESCE(SUM(CASE WHEN verified IS NOT NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN verified = 0 THEN 1 ELSE 0 END), 0)
         FROM scan_secrets WHERE scan_id=?",
        [scan_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    Ok(counts)
}

/// The value-level view of a scan's secrets.
pub fn secret_rollup(store: &Store, scan_id: &str) -> Result<SecretValueRollup> {
    let conn = store.read_db();
    let mut rollup = SecretValueRollup::default();

    {
        let mut stmt = conn.prepare(
            "SELECT type, COUNT(*), COUNT(DISTINCT value)
             FROM scan_secrets WHERE scan_id = ? GROUP BY type",
        )?;
        let rows = stmt.query_map([scan_id], |row| {
            Ok((
                read_text(row, 0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (secret_type, row_count, value_count) = row?;
            rollup.rows += row_count;
            rollup.distinct_values += value_count;
            rollup.by_type.insert(secret_type, value_count);
        }
    }

    // Nothing stored: the remaining queries would all answer zero, and the Go
    // reader returns the empty rollup here too.
    if rollup.rows == 0 {
        return Ok(rollup);
    }

    rollup.signal_values = conn.query_row(
        "SELECT COUNT(DISTINCT value) FROM scan_secrets
         WHERE scan_id = ?
           AND type NOT IN ('high_entropy_string', 'credential_context_string')
           AND severity != 'info'
           AND (policy_status IS NULL OR policy_status NOT IN ('DEMOTED_PUBLIC', 'INVALID_CHECKSUM'))",
        [scan_id],
        |row| row.get(0),
    )?;

    rollup.noise_values = conn.query_row(
        "SELECT COUNT(DISTINCT value) FROM scan_secrets
         WHERE scan_id = ? AND type = 'high_entropy_string'",
        [scan_id],
        |row| row.get(0),
    )?;

    // A value in six bundles is one finding seen six times, so this is the sum
    // of the occurrence counts over rows that name a file — the table keeps one
    // row per value, and a file list per value would put the duplication back.
    rollup.places = conn.query_row(
        "SELECT COALESCE(SUM(occurrences), 0) FROM scan_secrets
         WHERE scan_id = ? AND source_url != ''",
        [scan_id],
        |row| row.get(0),
    )?;

    {
        let mut stmt = conn.prepare(
            "SELECT severity, COUNT(*) FROM scan_secrets WHERE scan_id = ? GROUP BY severity",
        )?;
        let rows = stmt.query_map([scan_id], |row| {
            Ok((read_text(row, 0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (severity, count) = row?;
            rollup.by_severity.insert(severity, count);
        }
    }

    rollup.policy_known = conn.query_row(
        "SELECT COUNT(*) FROM scan_secrets
         WHERE scan_id = ? AND policy_status != '' AND policy_status != 'UNCLASSIFIED'",
        [scan_id],
        |row| row.get(0),
    )?;

    Ok(rollup)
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
            "INSERT INTO scan_secrets
             (scan_id, type, value, source_url, severity, description, policy_status, occurrences)
             VALUES
             ('s1','openai_api_key','sk-a','https://a.test/app.js','critical','openai','ESCALATED',2),
             ('s1','high_entropy_string','abc123def456','https://a.test/app.js','medium','noise','UNCLASSIFIED',1),
             ('s1','stripe_secret_key','sk_live_x','','low','stripe','DEMOTED_PUBLIC',1)",
            [],
        )
        .expect("secrets");
    }

    fn open(dir: &TestDir) -> Store {
        Store::open(dir.db_path()).expect("open")
    }

    #[test]
    fn the_rollup_counts_values_not_rows() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);

        let rollup = secret_rollup(&store, "s1").expect("rollup");

        assert_eq!(rollup.rows, 3);
        // One row per (type, value) is the storage contract, so distinct equals
        // rows here; the two numbers diverge only where a type repeats a value,
        // which the primary key forbids.
        assert_eq!(rollup.distinct_values, 3);
        assert_eq!(rollup.by_type.get("openai_api_key"), Some(&1));
        assert_eq!(rollup.by_type.get("high_entropy_string"), Some(&1));
        assert_eq!(rollup.noise_values, 1);
        // openai (escalated) is signal; stripe is DEMOTED_PUBLIC, and the
        // entropy family never counts.
        assert_eq!(rollup.signal_values, 1);
        assert_eq!(rollup.by_severity.get("critical"), Some(&1));
        assert_eq!(rollup.by_severity.get("medium"), Some(&1));
        assert_eq!(rollup.by_severity.get("low"), Some(&1));
        // Only the two rows with a source URL contribute places: 2 + 1.
        assert_eq!(rollup.places, 3);
        assert_eq!(
            rollup.policy_known, 2,
            "UNCLASSIFIED is the ingest default, not a verdict"
        );
    }

    #[test]
    fn an_empty_scan_rolls_up_to_zero() {
        let dir = TestDir::new();
        let store = open(&dir);
        let rollup = secret_rollup(&store, "missing").expect("rollup");
        assert_eq!(rollup, SecretValueRollup::default());
    }

    #[test]
    fn verification_is_tri_state() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);
        store
            .db()
            .execute(
                "UPDATE scan_secrets SET verified=1 WHERE value='sk-a' AND source_url LIKE 'https://a.%'",
                [],
            )
            .expect("verify");
        store
            .db()
            .execute(
                "UPDATE scan_secrets SET verified=0 WHERE value='sk_live_x'",
                [],
            )
            .expect("reject");

        let (checked, live, not_confirmed) = secret_verdict_counts(&store, "s1").expect("counts");
        assert_eq!((checked, live, not_confirmed), (2, 1, 1));

        let rows = load_secrets(&store, "s1").expect("rows");
        let openai = rows
            .iter()
            .find(|row| row.value == "sk-a" && row.source_url.starts_with("https://a."))
            .expect("openai row");
        assert_eq!(openai.verified, Some(true));

        let noise = rows
            .iter()
            .find(|row| row.r#type == "high_entropy_string")
            .expect("noise row");
        assert_eq!(noise.verified, None, "unchecked is not 'not confirmed'");
    }

    #[test]
    fn load_secrets_keeps_values_verbatim() {
        let dir = TestDir::new();
        let store = open(&dir);
        seed(&store);
        let rows = load_secrets(&store, "s1").expect("rows");
        assert!(
            rows.iter().any(|row| row.value == "sk_live_x"),
            "a reader must be able to copy the value into a provider checker"
        );
    }
}
