//! Server-side safe-check queue.
//!
//! The queue runs pending registered safe checks sequentially in a worker
//! thread, so the browser does not have to drive hundreds of requests. It is
//! intentionally one-at-a-time and bounded by the existing per-check timeout;
//! stop is cooperative and takes effect after the in-flight check.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde_json::{json, Value};

use crate::Response;

#[derive(Debug, Clone, Default)]
struct DeviceProgress {
    total: usize,
    done: usize,
    failed: usize,
    state: String,
}

#[derive(Debug, Clone, Default)]
struct QueueStatus {
    running: bool,
    stop_requested: bool,
    total: usize,
    done: usize,
    failed: usize,
    current: String,
    devices: HashMap<String, DeviceProgress>,
}

fn states() -> &'static Mutex<HashMap<String, QueueStatus>> {
    static STATES: OnceLock<Mutex<HashMap<String, QueueStatus>>> = OnceLock::new();
    STATES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn view(engagement_id: &str, status: &QueueStatus) -> Value {
    json!({
        "engagement_id": engagement_id,
        "running": status.running,
        "stop_requested": status.stop_requested,
        "total": status.total,
        "done": status.done,
        "failed": status.failed,
        "remaining": status.total.saturating_sub(status.done + status.failed),
        "current": status.current,
        "devices": status.devices.iter().map(|(host, device)| json!({
            "host": host,
            "total": device.total,
            "done": device.done,
            "failed": device.failed,
            "state": device.state,
        })).collect::<Vec<Value>>(),
    })
}

/// `GET /api/m/netvapt/engagements/{id}/checks/queue`
pub fn status(engagement_id: &str) -> Response {
    let states = states()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let status = states.get(engagement_id).cloned().unwrap_or_default();
    Response::json(200, view(engagement_id, &status))
}

pub fn is_running(engagement_id: &str) -> bool {
    let states = states()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    states
        .get(engagement_id)
        .is_some_and(|status| status.running)
}

pub fn stop_requested(engagement_id: &str) -> bool {
    let states = states()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    states
        .get(engagement_id)
        .is_some_and(|status| status.stop_requested)
}

/// `POST /api/m/netvapt/engagements/{id}/checks/queue/stop`
pub fn stop(engagement_id: &str) -> Response {
    let mut states = states()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let status = states.entry(engagement_id.to_string()).or_default();
    if status.running {
        status.stop_requested = true;
    }
    Response::json(200, view(engagement_id, status))
}

/// `POST /api/m/netvapt/engagements/{id}/checks/queue`
///
/// An optional `{"hosts":["192.168.1.5"]}` body limits the queue to selected
/// devices. An empty/absent list keeps the old all-devices behavior.
pub fn start(
    store: Option<&jsscan_store::Store>,
    engagement_id: &str,
    request: &crate::Request,
) -> Response {
    let Some(store) = store.cloned() else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let body = serde_json::from_slice::<serde_json::Value>(&request.body)
        .unwrap_or(serde_json::Value::Null);
    let selected: std::collections::HashSet<String> = body["hosts"]
        .as_array()
        .map(|hosts| {
            hosts
                .iter()
                .filter_map(|host| host.as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let retry_failed = body["retry_failed"].as_bool().unwrap_or(false);
    let engagement = match store.get_engagement(engagement_id) {
        Ok(Some(engagement)) => engagement,
        Ok(None) => return Response::json(404, json!({ "error": "engagement not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    if engagement.authorization.trim().is_empty() {
        return Response::json(
            403,
            json!({ "error": "record the engagement authorization before running checks" }),
        );
    }
    let scope = crate::vapt_scope::load_scope(&engagement.scope_json);
    let hypotheses = match store.hypotheses(engagement_id) {
        Ok(rows) => rows,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let pending: Vec<(String, String, String)> = hypotheses
        .iter()
        .filter(|hypothesis| {
            hypothesis.check_class == "safe"
                && !hypothesis.check_id.is_empty()
                && (if retry_failed {
                    hypothesis.check_status == "error"
                } else {
                    hypothesis.check_status == "none"
                })
                && (selected.is_empty() || selected.contains(&hypothesis.host))
                // A host the engagement scope excludes is never queued, even if
                // the caller named it in `hosts`.
                && crate::vapt_scope::ip_in_scope(&scope, &engagement.cidr, &hypothesis.host)
        })
        .map(|hypothesis| {
            (
                hypothesis.id.clone(),
                hypothesis.host.clone(),
                format!("{}:{}", hypothesis.host, hypothesis.port),
            )
        })
        .collect();
    if pending.is_empty() {
        return Response::json(
            400,
            json!({ "error": "no pending safe checks; recompile or inspect existing results" }),
        );
    }

    {
        let mut states = states()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if states
            .get(engagement_id)
            .is_some_and(|status| status.running)
        {
            return Response::json(
                409,
                json!({ "error": "a check queue is already running for this engagement" }),
            );
        }
        let mut devices: HashMap<String, DeviceProgress> = HashMap::new();
        for (_, host, _) in &pending {
            devices
                .entry(host.clone())
                .or_insert_with(|| DeviceProgress {
                    state: "queued".to_string(),
                    ..DeviceProgress::default()
                })
                .total += 1;
        }
        states.insert(
            engagement_id.to_string(),
            QueueStatus {
                running: true,
                total: pending.len(),
                devices,
                ..QueueStatus::default()
            },
        );
    }

    let engagement = engagement_id.to_string();
    std::thread::spawn(move || {
        let mut done = 0usize;
        let mut failed = 0usize;
        for (hypothesis_id, host, label) in pending {
            // The engagement is re-read per item: a mid-queue authorization
            // clear or scope narrowing stops the queue, it does not finish it.
            let fresh = match store.get_engagement(&engagement) {
                Ok(Some(fresh)) => fresh,
                _ => break,
            };
            if fresh.authorization.trim().is_empty() {
                let mut states = states()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(status) = states.get_mut(&engagement) {
                    status.stop_requested = true;
                    status.current.clear();
                }
                break;
            }
            let scope = crate::vapt_scope::load_scope(&fresh.scope_json);
            if !crate::vapt_scope::ip_in_scope(&scope, &fresh.cidr, &host) {
                failed += 1;
                let mut states = states()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(status) = states.get_mut(&engagement) {
                    status.done = done;
                    status.failed = failed;
                    if let Some(device) = status.devices.get_mut(&host) {
                        device.failed += 1;
                        device.state = "failed".to_string();
                    }
                }
                continue;
            }
            {
                let mut states = states()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let Some(status) = states.get_mut(&engagement) else {
                    return;
                };
                if status.stop_requested {
                    break;
                }
                status.current = label;
                if let Some(device) = status.devices.get_mut(&host) {
                    device.state = "checking".to_string();
                }
            }
            let response =
                crate::vapt_assistant::run_check(Some(&store), &engagement, &hypothesis_id);
            let passed = response.status == 200;
            if passed {
                done += 1;
            } else {
                failed += 1;
            }
            let mut states = states()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(status) = states.get_mut(&engagement) {
                status.done = done;
                status.failed = failed;
                if let Some(device) = status.devices.get_mut(&host) {
                    if passed {
                        device.done += 1;
                    } else {
                        device.failed += 1;
                    }
                    if device.done + device.failed >= device.total {
                        device.state = if device.failed > 0 {
                            "failed".to_string()
                        } else {
                            "done".to_string()
                        };
                    }
                }
            }
        }
        let mut states = states()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(status) = states.get_mut(&engagement) {
            status.running = false;
            status.current.clear();
            for device in status.devices.values_mut() {
                if device.state == "queued" || device.state == "checking" {
                    device.state = if status.stop_requested {
                        "stopped".to_string()
                    } else {
                        "done".to_string()
                    };
                }
            }
        }
    });

    let status = states()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(engagement_id)
        .cloned()
        .unwrap_or_default();
    Response::json(202, view(engagement_id, &status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_queue_reports_idle_without_creating_one() {
        let response = status("eng-none");
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["running"], false);
        assert_eq!(body["total"], 0);
        assert_eq!(body["remaining"], 0);
    }

    #[test]
    fn starting_without_a_store_is_an_error() {
        let response = start(None, "eng-none", &crate::Request::new("POST", "/"));
        assert_eq!(response.status, 500);
    }
}
