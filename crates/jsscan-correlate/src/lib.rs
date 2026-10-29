//! The layer-1B join engine: surviving secret rows as bound capability tuples.
//!
//! Ported from `internal/correlate`. It is pure SQLite aggregation — same-bundle endpoint
//! joins, cross-bundle blast radius, and the needs-bind / escalated lists the dossier and
//! verify stages consume. It reads through the store's read handle and touches nothing
//! the runner writes, which is the point: these are heavy joins and they must not sit on
//! a scan-summary path.

use anyhow::Result;

use jsscan_store::Store;

/// The layer funnel snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub total: i64,
    pub demoted: i64,
    pub needs_bind: i64,
    pub escalated: i64,
    pub invalid: i64,
    pub unclassified: i64,
}

/// One capability tuple: a surviving secret bound to an endpoint skeleton the same
/// bundle declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    pub scan_id: String,
    pub r#type: String,
    pub value: String,
    pub source_url: String,
    pub endpoint: String,
    pub method: String,
    pub param: String,
}

/// A value present in several bundles — the blast-radius backbone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub r#type: String,
    pub value: String,
    pub bundles: i64,
    pub scans: i64,
}

const LIVE_STATUSES: &str = "('UNCLASSIFIED','NEEDS_SCOPE_BIND','ESCALATED_CRITICAL')";

/// The policy_status distribution.
///
/// Rows with an empty status (written by pre-normalisation tooling) count as
/// unclassified, so the four explicit buckets always sum to the total.
pub fn funnel(store: &Store) -> Result<Stats> {
    let conn = store.read_db();
    let stats = conn.query_row(
        "SELECT COUNT(*),
           COALESCE(SUM(policy_status='DEMOTED_PUBLIC'),0),
           COALESCE(SUM(policy_status='NEEDS_SCOPE_BIND'),0),
           COALESCE(SUM(policy_status='ESCALATED_CRITICAL'),0),
           COALESCE(SUM(policy_status='INVALID_CHECKSUM'),0),
           COALESCE(SUM(policy_status='UNCLASSIFIED' OR policy_status=''),0)
         FROM scan_secrets",
        [],
        |row| {
            Ok(Stats {
                total: row.get(0)?,
                demoted: row.get(1)?,
                needs_bind: row.get(2)?,
                escalated: row.get(3)?,
                invalid: row.get(4)?,
                unclassified: row.get(5)?,
            })
        },
    )?;
    Ok(stats)
}

/// Pair each surviving secret with the request skeletons from the same bundle.
pub fn bound_endpoints(store: &Store, limit: i64) -> Result<Vec<Bound>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(&format!(
        "SELECT s.scan_id, s.type, s.value, s.source_url, p.endpoint, p.http_method, p.param_name
         FROM scan_secrets s
         JOIN scan_params p ON p.scan_id = s.scan_id AND p.source_url = s.source_url
         WHERE s.policy_status IN {LIVE_STATUSES} AND p.endpoint <> ''
         ORDER BY s.entropy DESC LIMIT ?1"
    ))?;
    let rows = stmt.query_map([limit], |row| {
        Ok(Bound {
            scan_id: row.get(0)?,
            r#type: row.get(1)?,
            value: row.get(2)?,
            source_url: row.get(3)?,
            endpoint: row.get(4)?,
            method: row.get(5)?,
            param: row.get(6)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Rank shared, non-demoted values across bundles.
///
/// A value in one bundle is an internal or admin asset; two to eight bundles is a
/// first-party micro-frontend pool (the maximum blast radius); more than twenty-five is
/// usually a third-party SDK default.
pub fn blast_top(store: &Store, min_bundles: i64, limit: i64) -> Result<Vec<Share>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(&format!(
        "SELECT s.type, s.value,
           COUNT(DISTINCT s.source_url) bundles, COUNT(DISTINCT s.scan_id) scans
         FROM scan_secrets s
         WHERE s.policy_status IN {LIVE_STATUSES}
         GROUP BY s.type, s.value
         HAVING bundles >= ?1
         ORDER BY bundles DESC LIMIT ?2"
    ))?;
    let rows = stmt.query_map([min_bundles, limit], |row| {
        Ok(Share {
            r#type: row.get(0)?,
            value: row.get(1)?,
            bundles: row.get(2)?,
            scans: row.get(3)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// High-entropy survivors that bound to no endpoint skeleton — the orphan audit list.
pub fn unbound_top(store: &Store, limit: i64) -> Result<Vec<Share>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(&format!(
        "SELECT s.type, s.value, COUNT(DISTINCT s.source_url) bundles, 1 scans
         FROM scan_secrets s
         LEFT JOIN scan_params p ON p.scan_id = s.scan_id AND p.source_url = s.source_url AND p.endpoint <> ''
         WHERE s.policy_status IN {LIVE_STATUSES} AND s.entropy >= 4.0 AND p.source_url IS NULL
         GROUP BY s.type, s.value
         ORDER BY bundles DESC, s.entropy DESC LIMIT ?1"
    ))?;
    let rows = stmt.query_map([limit], |row| {
        Ok(Share {
            r#type: row.get(0)?,
            value: row.get(1)?,
            bundles: row.get(2)?,
            scans: row.get(3)?,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// The AST call-site roles among survivors (a diagnostic, not a ranking).
pub fn sink_top(store: &Store) -> Result<Vec<Share>> {
    let conn = store.read_db();
    let mut stmt = conn.prepare(&format!(
        "SELECT ast_sink_type, COUNT(*) bundles
         FROM scan_secrets WHERE policy_status IN {LIVE_STATUSES}
         GROUP BY ast_sink_type ORDER BY bundles DESC"
    ))?;
    let rows = stmt.query_map([], |row| {
        Ok(Share {
            r#type: row.get(0)?,
            value: String::new(),
            bundles: row.get(1)?,
            scans: 0,
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn fixture() -> (TestDir, Store) {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        store
            .db()
            .execute_batch(
                "INSERT INTO scan_secrets (scan_id,type,value,context,source_url,severity,entropy,policy_status) VALUES
                   ('S1','api_key','AK123','ctx','https://h.test/app.js','high',4.5,'UNCLASSIFIED'),
                   ('S1','api_key','BZ456','ctx','https://h.test/app.js','high',4.5,'NEEDS_SCOPE_BIND'),
                   ('S1','api_key','CD789','ctx','https://h.test/vendor.js','high',4.9,'ESCALATED_CRITICAL'),
                   ('S1','mapbox_secret_token','sk.dead','ctxx','https://h.test/vendor.js','high',4.2,'DEMOTED_PUBLIC');
                 INSERT INTO scan_params (scan_id,host,param_name,source_url,endpoint,http_method) VALUES
                   ('S1','h.test','id','https://h.test/app.js','https://api.h.test/v2/records','PUT');",
            )
            .expect("seed");
        (dir, store)
    }

    #[test]
    fn the_funnel_counts_every_bucket_and_empty_statuses() {
        let (_dir, store) = fixture();
        let stats = funnel(&store).expect("funnel");
        assert_eq!(
            stats,
            Stats {
                total: 4,
                demoted: 1,
                needs_bind: 1,
                escalated: 1,
                invalid: 0,
                unclassified: 1,
            }
        );
    }

    #[test]
    fn surviving_secrets_bind_to_their_own_bundle_only() {
        let (_dir, store) = fixture();
        let bound = bound_endpoints(&store, 10).expect("bound");
        assert_eq!(bound.len(), 2, "{bound:?}");

        let mut values: Vec<&str> = bound.iter().map(|row| row.value.as_str()).collect();
        values.sort_unstable();
        assert_eq!(
            values,
            vec!["AK123", "BZ456"],
            "the demoted value never binds"
        );

        let first = &bound[0];
        assert_eq!(first.param, "id");
        assert_eq!(first.method, "PUT");
        assert_eq!(first.endpoint, "https://api.h.test/v2/records");
    }

    #[test]
    fn blast_radius_ignores_demoted_values() {
        let (_dir, store) = fixture();
        let top = blast_top(&store, 1, 10).expect("blast");
        let keys: Vec<(&str, &str)> = top
            .iter()
            .map(|share| (share.r#type.as_str(), share.value.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("api_key", "AK123"),
                ("api_key", "BZ456"),
                ("api_key", "CD789")
            ],
            "one bundle each, and never the demoted row"
        );
    }

    #[test]
    fn unbound_reports_high_entropy_survivors_without_a_skeleton() {
        let (_dir, store) = fixture();
        let orphans = unbound_top(&store, 10).expect("unbound");
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].value, "CD789", "the vendor bundle has no params");
    }
}
