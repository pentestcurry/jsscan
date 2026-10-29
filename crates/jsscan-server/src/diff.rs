//! `GET /api/scans/{id}/diff?other=…` — one scan against another.
//!
//! Ported from `platform.ComputeDiff` and `handleDiff`. The handler compares summaries, so
//! the URL, parameter and secret arrays are empty by construction on this route — the
//! summary read does not load those tables, and inventing them here would make the route
//! answer something Go does not. Hosts (with exclusions applied), tech hints and nuclei
//! rows are what the summary does carry, and they are what this compares.

use std::collections::{BTreeMap, BTreeSet};

use jsscan_core::model::HostRow;
use jsscan_store::Store;
use serde_json::{json, Map, Value};

use crate::{Request, Response};

struct ScanRows {
    hosts: Vec<HostRow>,
    nuclei: Vec<Value>,
}

pub fn handler(store: &Store, request: &Request, id: &str) -> Response {
    let other = request
        .query
        .iter()
        .find(|(key, _)| key == "other")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    if other.is_empty() {
        return Response::json(400, json!({ "error": "other scan ID required" }));
    }

    let old = match load(store, &other) {
        Ok(Some(rows)) => rows,
        Ok(None) => {
            return Response::json(
                404,
                json!({ "error": "other scan not found: scan not found" }),
            )
        }
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let new = match load(store, id) {
        Ok(Some(rows)) => rows,
        Ok(None) => {
            return Response::json(404, json!({ "error": "scan not found: scan not found" }))
        }
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };

    Response::json(200, compute(&old, &new))
}

fn load(store: &Store, id: &str) -> anyhow::Result<Option<ScanRows>> {
    if !store.scan_exists(id)? {
        return Ok(None);
    }
    let excluded = jsscan_store::load_exclusions(store, id)?;
    let hosts =
        jsscan_store::scope::apply_host_exclusions(jsscan_store::load_hosts(store, id)?, &excluded);
    let nuclei = jsscan_store::load_nuclei(store, id)?
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(ScanRows { hosts, nuclei }))
}

fn compute(old: &ScanRows, new: &ScanRows) -> Value {
    let mut hosts_added = Vec::new();
    let mut hosts_removed = Vec::new();
    let mut hosts_changed = Vec::new();
    let mut tech_changed = Vec::new();

    let old_hosts: BTreeMap<&str, &HostRow> = old
        .hosts
        .iter()
        .map(|host| (host.host.as_str(), host))
        .collect();
    let new_hosts: BTreeMap<&str, &HostRow> = new
        .hosts
        .iter()
        .map(|host| (host.host.as_str(), host))
        .collect();

    for (name, new_host) in &new_hosts {
        match old_hosts.get(name) {
            None => hosts_added.push(serde_json::to_value(new_host).unwrap_or(Value::Null)),
            Some(old_host) => {
                let tls_changed = old_host.tls_valid != new_host.tls_valid;
                if old_host.status != new_host.status || tls_changed {
                    hosts_changed.push(json!({
                        "host": name,
                        "old_status": old_host.status,
                        "new_status": new_host.status,
                        "old_tls": tls_label(old_host.tls_valid),
                        "new_tls": tls_label(new_host.tls_valid),
                    }));
                }
                if old_host.tech_hints != new_host.tech_hints {
                    let old_set: BTreeSet<&String> = old_host.tech_hints.iter().collect();
                    let new_set: BTreeSet<&String> = new_host.tech_hints.iter().collect();
                    let added: Vec<&String> = new_set.difference(&old_set).copied().collect();
                    let removed: Vec<&String> = old_set.difference(&new_set).copied().collect();
                    tech_changed.push(json!({
                        "host": name,
                        "old_hints": old_host.tech_hints,
                        "new_hints": new_host.tech_hints,
                        "added": added,
                        "removed": removed,
                    }));
                }
            }
        }
    }
    for (name, old_host) in &old_hosts {
        if !new_hosts.contains_key(name) {
            hosts_removed.push(serde_json::to_value(old_host).unwrap_or(Value::Null));
        }
    }

    let (nuclei_added, nuclei_removed) = keyed_difference(&old.nuclei, &new.nuclei, |row| {
        format!(
            "{}|{}|{}",
            row["template_id"].as_str().unwrap_or(""),
            row["host"].as_str().unwrap_or(""),
            row["matched_at"].as_str().unwrap_or("")
        )
    });

    let mut diff = Map::new();
    diff.insert("hosts_added".into(), Value::Array(hosts_added));
    diff.insert("hosts_removed".into(), Value::Array(hosts_removed));
    diff.insert("hosts_changed".into(), Value::Array(hosts_changed));
    // The summary read does not load these tables; the arrays are empty on this route by
    // construction, and Go marshals the nil slices as null.
    diff.insert("urls_added".into(), Value::Null);
    diff.insert("urls_removed".into(), Value::Null);
    diff.insert("params_added".into(), Value::Null);
    diff.insert("params_removed".into(), Value::Null);
    diff.insert("secrets_added".into(), Value::Null);
    diff.insert("secrets_removed".into(), Value::Null);
    diff.insert("nuclei_added".into(), Value::Array(nuclei_added));
    diff.insert("nuclei_removed".into(), Value::Array(nuclei_removed));
    diff.insert("js_content_changed".into(), Value::Null);
    diff.insert("tech_hints_changed".into(), Value::Array(tech_changed));
    Value::Object(diff)
}

fn keyed_difference(
    old: &[Value],
    new: &[Value],
    key: impl Fn(&Value) -> String,
) -> (Vec<Value>, Vec<Value>) {
    let old_keys: BTreeSet<String> = old.iter().map(&key).collect();
    let new_keys: BTreeSet<String> = new.iter().map(&key).collect();
    let added = new
        .iter()
        .filter(|row| !old_keys.contains(&key(row)))
        .cloned()
        .collect();
    let removed = old
        .iter()
        .filter(|row| !new_keys.contains(&key(row)))
        .cloned()
        .collect();
    (added, removed)
}

fn tls_label(valid: Option<bool>) -> &'static str {
    match valid {
        None => "unknown",
        Some(true) => "valid",
        Some(false) => "invalid",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(name: &str, status: &str, tls: Option<bool>, hints: &[&str]) -> HostRow {
        HostRow {
            host: name.into(),
            status: status.into(),
            tls_valid: tls,
            tech_hints: hints.iter().map(|hint| hint.to_string()).collect(),
            ..HostRow::default()
        }
    }

    #[test]
    fn hosts_add_remove_and_change_with_their_tls_state() {
        let old = ScanRows {
            hosts: vec![
                host("keep.test", "alive", Some(true), &["nginx"]),
                host("gone.test", "alive", None, &[]),
            ],
            nuclei: vec![],
        };
        let new = ScanRows {
            hosts: vec![
                host("keep.test", "dead", Some(false), &["nginx", "react"]),
                host("new.test", "alive", None, &[]),
            ],
            nuclei: vec![],
        };
        let diff = compute(&old, &new);

        assert_eq!(diff["hosts_added"].as_array().expect("added").len(), 1);
        assert_eq!(diff["hosts_removed"].as_array().expect("removed").len(), 1);
        let changed = diff["hosts_changed"].as_array().expect("changed");
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0]["old_status"], "alive");
        assert_eq!(changed[0]["new_status"], "dead");
        assert_eq!(changed[0]["old_tls"], "valid");
        assert_eq!(changed[0]["new_tls"], "invalid");

        let hints = diff["tech_hints_changed"].as_array().expect("hints");
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0]["added"], json!(["react"]));
        assert_eq!(hints[0]["removed"], json!([]));
    }

    #[test]
    fn the_tables_the_summary_does_not_load_are_null_not_empty() {
        let diff = compute(&ScanRows::default_rows(), &ScanRows::default_rows());
        assert_eq!(diff["urls_added"], Value::Null);
        assert_eq!(diff["params_removed"], Value::Null);
        assert_eq!(diff["secrets_added"], Value::Null);
        assert_eq!(diff["js_content_changed"], Value::Null);
        assert_eq!(diff["hosts_added"], json!([]));
    }

    impl ScanRows {
        fn default_rows() -> Self {
            Self {
                hosts: vec![],
                nuclei: vec![],
            }
        }
    }
}
