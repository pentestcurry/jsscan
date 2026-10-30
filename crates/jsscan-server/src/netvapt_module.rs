//! The netvapt module's read surface: interfaces, runs, one run, delete.
//!
//! Ported from `cmd/serve/modules_netvapt.go`. The module owns the `/api/m/netvapt` prefix
//! and nothing else — no scan rows, no netguard dialing — and a net run is not a scan: the
//! tables are keyed by `run_id` and the scan delete cascade cannot reach them.

use jsscan_store::netvapt::{NetPort, NetRun};
use jsscan_store::Store;
use serde_json::{json, Value};

use crate::{Request, Response};

const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;

/// `GET /api/m/netvapt/interfaces` — the segments the operator may offer, measured.
pub fn interfaces() -> Response {
    let views: Vec<Value> = jsscan_netvapt::interfaces()
        .into_iter()
        .map(|iface| {
            json!({
                "name": iface.name,
                "address": iface.address,
                "cidrs": iface.cidrs,
            })
        })
        .collect();
    Response::json(200, json!({ "interfaces": views }))
}

fn limit(request: &Request) -> usize {
    request
        .query
        .iter()
        .find(|(key, _)| key == "limit")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .filter(|value| *value > 0 && *value <= MAX_LIMIT)
        .unwrap_or(DEFAULT_LIMIT)
}

/// `GET /api/m/netvapt/runs` — newest first, capped.
pub fn list_runs(store: Option<&Store>, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let runs = match store.list_net_runs(limit(request)) {
        Ok(runs) => runs,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let views: Vec<Value> = runs.iter().map(run_view).collect();
    Response::json(200, json!({ "runs": views, "total": views.len() }))
}

/// `GET /api/m/netvapt/runs/{id}` — the run with its devices and their answers.
pub fn get_run(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let run = match store.get_net_run(id) {
        Ok(Some(run)) => run,
        Ok(None) => return Response::json(404, json!({ "error": "net run not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let hosts = match store.net_hosts(id) {
        Ok(hosts) => hosts,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let ports = match store.net_ports(id) {
        Ok(ports) => ports,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };

    // Grouped per address, in the order the probe recorded them. A host with no answers
    // carries `null`, matching the Go view's nil slice.
    let mut by_ip: std::collections::HashMap<&str, Vec<&NetPort>> =
        std::collections::HashMap::new();
    for port in &ports {
        by_ip.entry(port.ip.as_str()).or_default().push(port);
    }
    let views: Vec<Value> = hosts
        .iter()
        .map(|host| {
            let host_ports = by_ip.get(host.ip.as_str()).map(|rows| {
                rows.iter()
                    .map(|port| json!({ "port": port.port, "state": port.state }))
                    .collect::<Vec<Value>>()
            });
            json!({
                "ip": host.ip,
                "mac": host.mac,
                "vendor": host.vendor,
                "hostnames": split_list(&host.hostnames),
                "os_hint": host.os_hint,
                "ttl": host.ttl,
                "sources": split_list(&host.sources),
                "ports": host_ports,
            })
        })
        .collect();

    Response::json(
        200,
        json!({ "run": run_view(&run), "hosts": views, "ports": ports.len() }),
    )
}

/// `DELETE /api/m/netvapt/runs/{id}` — the run and its devices, in one transaction.
pub fn delete_run(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    match store.delete_net_run(id) {
        Ok(()) => Response::json(200, json!({ "deleted": true })),
        Err(error) => Response::json(404, json!({ "error": error.to_string() })),
    }
}

fn run_view(run: &NetRun) -> Value {
    json!({
        "id": run.id,
        "cidr": run.cidr,
        "iface": run.iface,
        "routed": run.routed,
        "status": run.status,
        "error": run.error,
        "host_count": run.host_count,
        "packets_sent": run.packets_sent,
        "duration_ms": run.duration_ms,
        "created_at": seconds(&run.created_at),
        "finished_at": seconds(&run.finished_at),
    })
}

/// The stored timestamp keeps nanoseconds; the view reports whole seconds, as `time.RFC3339`.
fn seconds(stamp: &str) -> String {
    let Some(dot) = stamp.find('.') else {
        return stamp.to_string();
    };
    let Some(zulu) = stamp.rfind('Z') else {
        return stamp.to_string();
    };
    if dot > zulu {
        return stamp.to_string();
    }
    format!("{}{}", &stamp[..dot], &stamp[zulu..])
}

/// A comma-separated stored list, as the view's array.
fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stored_nanoseconds_are_dropped_from_the_view() {
        assert_eq!(
            seconds("2026-10-29T12:00:00.123456789Z"),
            "2026-10-29T12:00:00Z"
        );
        assert_eq!(seconds("2026-10-29T12:00:00Z"), "2026-10-29T12:00:00Z");
        assert_eq!(seconds(""), "");
    }

    #[test]
    fn an_empty_list_is_empty_not_a_blank_entry() {
        assert_eq!(split_list(""), Vec::<String>::new());
        assert_eq!(split_list("a, b,,"), vec!["a".to_string(), "b".to_string()]);
    }
}
