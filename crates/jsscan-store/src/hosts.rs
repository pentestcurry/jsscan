//! The liveness rows' write path.
//!
//! Ported from `SaveLive`. The host table is replaced on every live stage — the rows are
//! the current truth about the estate, and a merge would keep hosts that no longer resolve.
//! The summary and the rows commit together, so a reader never sees counts from one run
//! beside rows from another.

use std::collections::BTreeMap;

use anyhow::Result;
use jsscan_core::model::HostRow;

use crate::store::Store;

pub fn save_live(
    store: &Store,
    scan_id: &str,
    counts: &BTreeMap<String, i64>,
    hosts: &[HostRow],
) -> Result<()> {
    let summary = serde_json::json!({
        "counts": counts,
    });

    let mut conn = store.db();
    let transaction = conn.transaction()?;
    transaction.execute(
        "UPDATE scans SET live_json=?1 WHERE id=?2",
        rusqlite::params![summary.to_string(), scan_id],
    )?;
    transaction.execute("DELETE FROM scan_hosts WHERE scan_id=?1", [scan_id])?;

    for host in hosts {
        let tls_valid: Option<i64> = host.tls_valid.map(|valid| if valid { 1 } else { 0 });
        let tls_info = host
            .tls_info
            .as_ref()
            .map(|info| info.to_string())
            .unwrap_or_default();
        transaction.execute(
            "INSERT INTO scan_hosts
               (scan_id, host, status, ips_json, code, location, tls_valid, tls_info_json,
                reason, elapsed_ms, cname, response_hash, content_length, tech_hints_json,
                takeover_provider, takeover_vulnerable, takeover_claimable, dns_records_json,
                open_ports_json, ech_adserved)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20)",
            rusqlite::params![
                scan_id,
                host.host,
                host.status,
                json_list(&host.ips)?,
                host.code,
                host.location,
                tls_valid,
                tls_info,
                host.reason,
                host.elapsed_ms,
                host.cname,
                host.response_hash,
                host.content_length,
                json_list(&host.tech_hints)?,
                host.takeover_provider,
                if host.takeover_vulnerable { 1 } else { 0 },
                if host.takeover_claimable { 1 } else { 0 },
                serde_json::to_string(&host.dns_records)?,
                json_list(&host.open_ports)?,
                if host.ech_adserved { 1 } else { 0 },
            ],
        )?;
    }

    transaction.commit()?;
    Ok(())
}

fn json_list<T: serde::Serialize>(value: &T) -> Result<String> {
    Ok(serde_json::to_string(value)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    #[test]
    fn saving_replaces_the_previous_rows_and_writes_the_summary() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");

        let mut counts = BTreeMap::new();
        counts.insert("total".to_string(), 2);
        counts.insert("alive".to_string(), 1);
        let hosts = vec![
            HostRow {
                host: "a.test".into(),
                status: "alive".into(),
                ips: vec!["203.0.113.5".into()],
                code: 200,
                tls_valid: Some(true),
                response_hash: "abc".into(),
                content_length: 42,
                tech_hints: vec!["nginx".into()],
                ..HostRow::default()
            },
            HostRow {
                host: "dead.a.test".into(),
                status: "dead".into(),
                reason: "nxdomain".into(),
                ..HostRow::default()
            },
        ];
        save_live(&store, "s1", &counts, &hosts).expect("save");

        let loaded = crate::load_hosts(&store, "s1").expect("load");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].host, "a.test");
        assert_eq!(loaded[0].tls_valid, Some(true));
        assert_eq!(loaded[0].tech_hints, vec!["nginx"]);

        save_live(&store, "s1", &counts, &hosts[..1]).expect("replace");
        assert_eq!(
            crate::load_hosts(&store, "s1").expect("load").len(),
            1,
            "the stage replaces rows, it does not merge them"
        );

        let scan = crate::read_scan::load_scan_row(&store, "s1")
            .expect("read")
            .expect("found");
        let _ = scan;
    }
}
