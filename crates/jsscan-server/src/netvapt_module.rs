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

/// One in-flight slot per network. Two sweeps of the same segment would double the packet
/// rate the operator asked for.
#[derive(Default, Clone)]
pub struct RunGuard {
    running: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

impl RunGuard {
    fn claim(&self, key: &str) -> bool {
        match self.running.lock() {
            Ok(mut set) => set.insert(key.to_string()),
            Err(_) => true,
        }
    }

    fn release(&self, key: &str) {
        if let Ok(mut set) = self.running.lock() {
            set.remove(key);
        }
    }
}

const DEFAULT_PASSIVE_MS: i32 = 30_000;
const MIN_PASSIVE_MS: i32 = 5_000;
const MAX_PASSIVE_MS: i32 = 120_000;
const DEFAULT_RATE_PPS: f64 = 50.0;
const MAX_RATE_PPS: f64 = 200.0;
const MAX_PORTS: usize = 64;

/// `POST /api/m/netvapt/runs` — validate, claim the segment, and let the helper run.
///
/// Ported from `handleNetStart`. The handler validates everything the helper would refuse,
/// so a bad request is a 400 here rather than a helper that exits with a usage error after
/// the operator has waited for a spawn.
pub fn start_run(guard: &RunGuard, store: Option<&Store>, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    if request.body.len() > 64 * 1024 {
        return Response::json(400, json!({ "error": "invalid JSON body" }));
    }
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };

    let iface = body["iface"].as_str().unwrap_or("").trim().to_string();
    if iface.is_empty() {
        return Response::json(400, json!({ "error": "iface is required" }));
    }
    let raw_cidr = body["cidr"].as_str().unwrap_or("").trim().to_string();
    let prefix = match jsscan_netvapt::validate_cidr(&raw_cidr) {
        Ok(prefix) => prefix,
        Err(error) => return Response::json(400, json!({ "error": error.to_string() })),
    };
    let routed = body["routed"].as_bool().unwrap_or(false);

    let attached = match attached_to(&iface, &prefix) {
        Ok(attached) => attached,
        Err(message) => return Response::json(400, json!({ "error": message })),
    };
    if !attached && !routed {
        return Response::json(
            400,
            json!({
                "error": format!(
                    "netvapt: {prefix} is not configured on {iface} — enable routed scan to reach it through the default gateway"
                ),
            }),
        );
    }

    let mut passive_ms = body["passive_ms"].as_i64().unwrap_or(0) as i32;
    if passive_ms == 0 {
        passive_ms = DEFAULT_PASSIVE_MS;
    }
    passive_ms = passive_ms.clamp(MIN_PASSIVE_MS, MAX_PASSIVE_MS);
    let mut rate_pps = body["rate_pps"].as_f64().unwrap_or(0.0);
    if rate_pps <= 0.0 {
        rate_pps = DEFAULT_RATE_PPS;
    }
    rate_pps = rate_pps.min(MAX_RATE_PPS);

    let ports = match normalize_ports(&body) {
        Ok(ports) => ports,
        Err(message) => return Response::json(400, json!({ "error": message })),
    };

    let key = prefix.to_string();
    if !guard.claim(&key) {
        return Response::json(
            409,
            json!({ "error": format!("a run for {key} is already in flight") }),
        );
    }

    let run_id = new_run_id();
    let run = NetRun::queued(&run_id, &key, &iface, routed);
    if let Err(error) = store.create_net_run(&run) {
        guard.release(&key);
        return Response::json(500, json!({ "error": error.to_string() }));
    }

    let options = jsscan_netvapt::Options {
        iface: iface.clone(),
        cidr: key.clone(),
        passive_ms,
        rate_pps,
        ports,
        // Reverse DNS needs a resolver API std does not expose; the helper reports no
        // hostnames, so the field stays empty rather than being invented.
        reverse_dns: false,
        routed,
    };
    let guard_key = key.clone();
    let worker = store.clone();
    let worker_guard = guard.clone();
    let worker_run = run_id.clone();
    std::thread::spawn(move || {
        run_probe(&worker, &worker_run, &options);
        // The claim is released by the run itself: a request that has already answered
        // cannot know when the helper finished.
        worker_guard.release(&guard_key);
    });
    Response::json(202, json!({ "id": run_id }))
}

fn run_probe(store: &Store, run_id: &str, options: &jsscan_netvapt::Options) {
    let _ = store.set_net_run_status(run_id, "running", "");
    match jsscan_netvapt::probe(options) {
        Ok(outcome) if outcome.timed_out => {
            let _ = store.set_net_run_status(
                run_id,
                "cancelled",
                "netvapt: the run exceeded its derived budget",
            );
        }
        Ok(outcome) => {
            for host in &outcome.result.hosts {
                if let Err(error) = store.add_net_host(&jsscan_store::netvapt::NetHost {
                    run_id: run_id.to_string(),
                    ip: host.ip.clone(),
                    mac: host.mac.clone(),
                    vendor: host.vendor.clone(),
                    hostnames: host.hostnames.join(","),
                    os_hint: host.os_hint.clone(),
                    ttl: host.ttl as i64,
                    sources: host.sources.join(","),
                }) {
                    let _ = store.set_net_run_status(run_id, "error", &error.to_string());
                    return;
                }
                for port in &host.ports {
                    if let Err(error) = store.add_net_port(&jsscan_store::netvapt::NetPort {
                        run_id: run_id.to_string(),
                        ip: host.ip.clone(),
                        port: port.port as i64,
                        state: port.state.clone(),
                        ..Default::default()
                    }) {
                        let _ = store.set_net_run_status(run_id, "error", &error.to_string());
                        return;
                    }
                }
            }
            let _ = store.set_net_run_counts(
                run_id,
                outcome.result.hosts.len() as i64,
                outcome.result.packets_sent,
                outcome.result.duration_ms,
            );
            let _ = store.set_net_run_status(run_id, "done", "");
        }
        Err(failure) => {
            let _ = store.set_net_run_status(run_id, "error", &failure.to_string());
        }
    }
}

/// Whether one of `iface`'s own addresses sits inside `prefix`.
fn attached_to(iface: &str, prefix: &jsscan_netvapt::Cidr) -> Result<bool, String> {
    let interfaces = jsscan_netvapt::interfaces();
    let Some(found) = interfaces.iter().find(|entry| entry.name == iface) else {
        return Err(format!("netvapt: no interface named {iface:?}"));
    };
    let address = found.address.split('/').next().unwrap_or("");
    let octets: Vec<u8> = address
        .split('.')
        .filter_map(|part| part.parse::<u8>().ok())
        .collect();
    if octets.len() != 4 {
        return Ok(false);
    }
    Ok(prefix.contains([octets[0], octets[1], octets[2], octets[3]]))
}

fn normalize_ports(body: &Value) -> Result<Vec<i32>, String> {
    let list = match body["ports"].as_array() {
        Some(list) => list,
        None => return Ok(Vec::new()),
    };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for value in list {
        let port = value.as_i64().unwrap_or(0);
        if !(1..=65535).contains(&port) {
            return Err(format!("port {port} is out of range"));
        }
        if seen.insert(port) {
            out.push(port as i32);
        }
    }
    if out.len() > MAX_PORTS {
        return Err(format!("at most {MAX_PORTS} ports per run"));
    }
    out.sort_unstable();
    Ok(out)
}

/// Sixteen random bytes as hex. `/dev/urandom` is the only randomness std can reach; when
/// it is unavailable the id falls back to time and pid, which is unique enough for a run id
/// and never used as a secret.
fn new_run_id() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        if file.read_exact(&mut bytes).is_ok() {
            return hex(&bytes);
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let seed = format!("{nanos}-{}", std::process::id());
    let mut bytes = [0u8; 16];
    for (index, byte) in seed.bytes().enumerate() {
        bytes[index % 16] ^= byte;
    }
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
