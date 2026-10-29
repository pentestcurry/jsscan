//! Router with state: the store.
//!
//! The stateless `handle` stays as the route table's owner; this wraps it and adds the
//! routes that need data. Keeping them separate means a route that forgets the store
//! cannot answer with a 500 — an endpoint with no store returns an empty list, because
//! "nothing configured" and "the database broke" are different facts and the dashboard
//! should not have to guess which it is seeing.

use serde_json::json;

use jsscan_runner::{Job, Queue, ScanOptions};
use jsscan_store::Store;

use crate::{handle as route, Request, Response};

/// The server's state.
pub struct App {
    store: Option<Store>,
    queue: Option<std::sync::Arc<Queue>>,
}

impl App {
    pub fn new(store: Option<Store>) -> Self {
        Self { store, queue: None }
    }

    /// An app that can start scans, not just read them.
    pub fn with_queue(store: Store, queue: std::sync::Arc<Queue>) -> Self {
        Self {
            store: Some(store),
            queue: Some(queue),
        }
    }

    pub fn handle(&self, request: &Request) -> Response {
        if let Some(rest) = request.path.strip_prefix("/api/scans/") {
            if let Some((id, kind)) = rest.split_once('/') {
                return self.scan_child(request, id, kind);
            }
            return self.scan_detail(request, rest);
        }
        match request.path.as_str() {
            "/api/scans" if request.method.eq_ignore_ascii_case("POST") => {
                self.create_scan(request)
            }
            "/api/scans" => self.scans(request),
            _ => route(request),
        }
    }

    /// `/api/scans/{id}/urls` and `/api/scans/{id}/secrets`.
    ///
    /// No paging yet: the whole list is returned. That is a correctness-safe default
    /// for a scan of this size and a bad one for a scan of a real target, so it is
    /// debt with a name rather than a guess at an argument shape.
    fn scan_child(&self, request: &Request, id: &str, kind: &str) -> Response {
        // The one mutation under /api/scans/{id}/ so far. It answers with the shell and
        // the verdict counts in one frame, which is what the dashboard's Secrets tab
        // paints — and what the Go handler returns.
        if kind == "verify-secrets" {
            return self.verify_secrets(request, id);
        }
        if request.method.to_uppercase() != "GET" {
            return Response::json(405, json!({ "error": "method not allowed" }));
        }
        let Some(store) = &self.store else {
            return Response::json(404, json!({ "error": "scan not found" }));
        };

        let result = match kind {
            "urls" => {
                jsscan_store::load_urls(store, id).map(|rows| ("urls", serde_json::to_value(rows)))
            }
            "secrets" => jsscan_store::load_secrets(store, id)
                .map(|rows| ("secrets", serde_json::to_value(rows))),
            "params" => {
                // Go pages this route: the response is an envelope with limit, offset
                // and total, and the rows are a page of it. Returning everything made
                // the row count disagree with the dashboard on a real scan (163 vs 100).
                let limit: usize = query_number(request, "limit").unwrap_or(100).min(1000);
                let offset: usize = query_number(request, "offset").unwrap_or(0);
                match jsscan_store::load_params(store, id) {
                    Ok(rows) => {
                        let total = rows.len();
                        let page: Vec<_> = rows.into_iter().skip(offset).take(limit).collect();
                        Ok((
                            "params",
                            Ok(json!({
                                "limit": limit,
                                "offset": offset,
                                "total": total,
                                "params": page,
                            })),
                        ))
                    }
                    Err(error) => Err(error),
                }
            }
            "hosts" => jsscan_store::load_hosts(store, id)
                .map(|rows| ("hosts", serde_json::to_value(rows))),
            "names" => jsscan_store::load_names(store, id)
                .map(|rows| ("names", serde_json::to_value(rows))),
            "findings" => jsscan_store::load_findings(store, id)
                .map(|rows| ("findings", serde_json::to_value(rows))),
            "nuclei" => jsscan_store::load_nuclei(store, id)
                .map(|rows| ("nuclei", serde_json::to_value(rows))),
            "authdiff" => jsscan_store::load_authdiff(store, id)
                .map(|rows| ("authdiff", serde_json::to_value(rows))),
            "module-exports" => jsscan_store::load_module_exports(store, id)
                .map(|rows| ("module-exports", serde_json::to_value(rows))),
            "source-names" => jsscan_store::load_source_names(store, id)
                .map(|rows| ("source-names", serde_json::to_value(rows))),
            "exclusions" => {
                let hosts = jsscan_store::load_exclusions(store, id);
                let urls = jsscan_store::load_url_exclusions(store, id);
                match (hosts, urls) {
                    (Ok(hosts), Ok(urls)) => {
                        Ok(("exclusions", Ok(json!({ "hosts": hosts, "urls": urls }))))
                    }
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            "evidence" => {
                // Rows and count together: the count is what the dashboard badge shows,
                // and computing it twice from different reads would let them disagree.
                let rows = jsscan_store::load_evidence(store, id);
                let count = jsscan_store::evidence_count(store, id);
                match (rows, count) {
                    (Ok(rows), Ok(count)) => {
                        Ok(("evidence", Ok(json!({ "count": count, "evidence": rows }))))
                    }
                    (Err(error), _) | (_, Err(error)) => Err(error),
                }
            }
            "summary" => jsscan_store::load_hosts(store, id).map(|rows| {
                (
                    "summary",
                    serde_json::to_value(jsscan_store::host_summary(&rows)),
                )
            }),
            _ => return Response::json(404, json!({ "error": "not found" })),
        };

        match result {
            // Evidence answers an object of its own (rows plus count); wrapping that in
            // another key would nest it as {"evidence": {"evidence": [...]}}. Params
            // answers Go's paging envelope for the same reason.
            Ok(("evidence", Ok(value))) => Response::json(200, value),
            Ok(("params", Ok(value))) => Response::json(200, value),
            Ok((key, Ok(value))) => Response::json(200, json!({ key: value })),
            Ok((_, Err(error))) => Response::json(500, json!({ "error": error.to_string() })),
            Err(error) => Response::json(500, json!({ "error": error.to_string() })),
        }
    }

    /// `POST /api/scans/{id}/verify-secrets` — the on-demand pass.
    ///
    /// Runs the same bounded, read-only probe set the runner uses, regardless of the
    /// stored `verify_secrets` switch: the button means "check now", the switch means
    /// "check after every crawl". A verification failure is a 500, because the caller
    /// asked for verdicts and none were written.
    fn verify_secrets(&self, request: &Request, id: &str) -> Response {
        if request.method.to_uppercase() != "POST" {
            return Response::json(405, json!({ "error": "method not allowed" }));
        }
        let Some(store) = &self.store else {
            return Response::json(404, json!({ "error": "scan not found" }));
        };
        match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(None) => return Response::json(404, json!({ "error": "scan not found" })),
            Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
            Ok(Some(_)) => {}
        }

        if let Err(error) = jsscan_runner::verify::verify_scan_live(store, id) {
            return Response::json(500, json!({ "error": error }));
        }
        let (checked, verified, not_confirmed) =
            match jsscan_store::secret_verdict_counts(store, id) {
                Ok(counts) => counts,
                Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
            };
        let scan = match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => scan,
            // The row was here a moment ago. A reader that vanished mid-request is a
            // broken store, not a missing scan, and saying 404 would hide that.
            Ok(None) => {
                return Response::json(500, json!({ "error": "scan vanished during verification" }))
            }
            Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
        };

        match serde_json::to_value(&scan) {
            Ok(scan) => Response::json(
                200,
                json!({
                    "scan": scan,
                    "checked": checked,
                    "verified": verified,
                    "not_confirmed": not_confirmed,
                    // Kept for older clients; the number means the same thing.
                    "rejected": not_confirmed,
                }),
            ),
            Err(error) => Response::json(500, json!({ "error": error.to_string() })),
        }
    }

    fn scan_detail(&self, request: &Request, id: &str) -> Response {
        if request.method.to_uppercase() != "GET" {
            return Response::json(405, json!({ "error": "method not allowed" }));
        }
        let Some(store) = &self.store else {
            return Response::json(404, json!({ "error": "scan not found" }));
        };
        match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => match serde_json::to_value(&scan) {
                Ok(value) => Response::json(200, value),
                Err(error) => Response::json(500, json!({ "error": error.to_string() })),
            },
            Ok(None) => Response::json(404, json!({ "error": "scan not found" })),
            Err(error) => Response::json(500, json!({ "error": error.to_string() })),
        }
    }

    /// `POST /api/scans` — create the row and answer. The scan itself is not started
    /// here: there is no supervisor to run it, and a thread that dies silently is a
    /// scan that looks queued forever.
    fn create_scan(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(503, json!({ "error": "no store configured" }));
        };

        let body: serde_json::Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(error) => {
                return Response::json(400, json!({ "error": format!("bad json: {error}") }))
            }
        };
        let domain = body["domain"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_string();
        if domain.is_empty() {
            return Response::json(400, json!({ "error": "domain is required" }));
        }

        let id = format!("scan-{}", next_id());
        let mut payload = json!({ "domain": domain });
        if body["sources"].is_array() {
            payload["sources"] = body["sources"].clone();
        }
        let options: jsscan_core::model::Options = match serde_json::from_value(payload) {
            Ok(options) => options,
            Err(error) => return Response::json(400, json!({ "error": error.to_string() })),
        };

        match store.create_scan(&id, &options) {
            Ok(_) => {
                // The row exists before the job is queued, so a worker that finishes
                // instantly cannot race the insert.
                let queued = self.queue.as_ref().map(|queue| {
                    queue.submit(Job {
                        scan_id: id.clone(),
                        options: ScanOptions {
                            domain: domain.clone(),
                            // The request carries no cap yet; the environment lets a
                            // live run choose one so it can terminate.
                            enumerate: std::env::var("JSSCAN_ENUM").is_ok(),
                            auth_headers: Vec::new(),
                            second_headers: Vec::new(),
                            max_requests: std::env::var("JSSCAN_MAX_REQUESTS")
                                .ok()
                                .and_then(|value| value.parse().ok())
                                .unwrap_or(500),
                        },
                        seeds: vec![format!("https://{domain}/")],
                    })
                });

                match queued {
                    Some(true) => Response::json(202, json!({ "id": id, "status": "queued" })),
                    Some(false) => Response::json(503, json!({ "error": "worker gone", "id": id })),
                    None => Response::json(
                        202,
                        json!({ "id": id, "status": "queued", "warnings": ["no worker configured"] }),
                    ),
                }
            }
            Err(error) => Response::json(500, json!({ "error": error.to_string() })),
        }
    }

    fn scans(&self, request: &Request) -> Response {
        if request.method.to_uppercase() != "GET" {
            return Response::json(
                405,
                json!({ "error": "method not allowed", "path": "/api/scans" }),
            );
        }

        let items = match &self.store {
            None => Vec::new(),
            Some(store) => match store.list_scans() {
                Ok(items) => items,
                Err(error) => {
                    // A broken database is a 500 and says so; it is not "no scans".
                    return Response::json(500, json!({ "error": error.to_string() }));
                }
            },
        };

        match serde_json::to_value(&items) {
            Ok(value) => Response::json(200, json!({ "scans": value })),
            Err(error) => Response::json(500, json!({ "error": error.to_string() })),
        }
    }
}

/// Monotonic-enough ids: the clock in nanoseconds. Two creates in the same nanosecond
/// would collide, which is why the counter is nudged on each call.
fn next_id() -> u128 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let bump = LAST.fetch_add(1, Ordering::Relaxed) as u128;
    now + bump
}

/// A numeric query parameter, if present and parseable.
fn query_number(request: &Request, name: &str) -> Option<usize> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| value.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle;

    #[test]
    fn with_no_store_the_list_is_empty_not_an_error() {
        let app = App::new(None);
        let response = app.handle(&Request::new("GET", "/api/scans"));
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["scans"], json!([]));
    }

    #[test]
    fn a_fresh_store_lists_nothing() {
        let path = std::env::temp_dir().join(format!("jsscan-app-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store));

        let response = app.handle(&Request::new("GET", "/api/scans"));
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["scans"], json!([]));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_verify_route_answers_with_verdict_counts() {
        let path = std::env::temp_dir().join(format!("jsscan-verify-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json)
                 VALUES ('s1','a.test','done','2026-01-01T00:00:00Z','{}')",
                [],
            )
            .expect("scan");
        // A generic label has no verifier, so this route is exercised without a provider.
        store
            .db()
            .execute(
                "INSERT INTO scan_secrets
                   (scan_id, type, value, severity, description, policy_status, occurrences)
                 VALUES ('s1','api_key','some-value','medium','d','UNCLASSIFIED',1)",
                [],
            )
            .expect("secret");
        let app = App::new(Some(store));

        let response = app.handle(&Request::new("POST", "/api/scans/s1/verify-secrets"));
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["checked"], 0, "an unverifiable type stays unchecked");
        assert_eq!(body["verified"], 0);
        assert_eq!(body["not_confirmed"], 0);
        assert_eq!(body["rejected"], 0);
        assert_eq!(body["scan"]["id"], "s1");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_verify_route_is_post_only_and_404s_on_an_unknown_scan() {
        let path = std::env::temp_dir().join(format!("jsscan-verify2-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store));

        let response = app.handle(&Request::new("GET", "/api/scans/s1/verify-secrets"));
        assert_eq!(response.status, 405, "verification mutates rows");

        let response = app.handle(&Request::new("POST", "/api/scans/missing/verify-secrets"));
        assert_eq!(response.status, 404);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unknown_scan_is_404_even_with_a_store() {
        let path = std::env::temp_dir().join(format!("jsscan-detail-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store));

        let response = app.handle(&Request::new("GET", "/api/scans/missing"));
        assert_eq!(response.status, 404);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["error"], "scan not found");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_child_routes_list_nothing_for_an_unknown_scan() {
        let path = std::env::temp_dir().join(format!("jsscan-child-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store));

        for kind in [
            "urls", "secrets", "params", "hosts", "names", "findings", "nuclei",
        ] {
            let response = app.handle(&Request::new("GET", &format!("/api/scans/s1/{kind}")));
            assert_eq!(response.status, 200, "{kind}");
            let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
            assert_eq!(body[kind], json!([]), "{kind}");
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_evidence_route_answers_rows_and_a_count() {
        let path = std::env::temp_dir().join(format!("jsscan-ev-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store));

        let response = app.handle(&Request::new("GET", "/api/scans/s1/evidence"));
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["count"], 0);
        assert_eq!(
            body["evidence"],
            json!([]),
            "the count and the rows must agree"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_child_routes_refuse_the_wrong_method() {
        let app = App::new(None);
        assert_eq!(
            app.handle(&Request::new("POST", "/api/scans/s1/urls"))
                .status,
            405
        );
        assert_eq!(
            app.handle(&Request::new("POST", "/api/scans/s1/secrets"))
                .status,
            405
        );
    }

    #[test]
    fn an_unknown_child_route_is_404() {
        let app = App::new(None);
        assert_eq!(
            app.handle(&Request::new("GET", "/api/scans/s1/bogus"))
                .status,
            404
        );
    }

    #[test]
    fn the_detail_route_refuses_the_wrong_method() {
        let app = App::new(None);
        assert_eq!(
            app.handle(&Request::new("POST", "/api/scans/x")).status,
            405
        );
    }

    #[test]
    fn creating_a_scan_writes_a_queued_row() {
        let path = std::env::temp_dir().join(format!("jsscan-create-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store.clone()));

        let request =
            Request::new("POST", "/api/scans").with_body(br#"{"domain":"a.test"}"#.to_vec());
        let response = app.handle(&request);
        assert_eq!(
            response.status,
            202,
            "{}",
            String::from_utf8_lossy(&response.body)
        );

        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        let id = body["id"].as_str().expect("id").to_string();
        assert!(
            store.scan_exists(&id).expect("exists"),
            "the row must be real"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_created_scan_is_actually_run() {
        let path = std::env::temp_dir().join(format!("jsscan-run-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");

        let queue = std::sync::Arc::new(Queue::start(
            store.clone(),
            Box::new(|_url| {
                Ok(jsscan_crawl::fetch::Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body: br#"const t = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";"#.to_vec(),
                    body_hash: "hash".to_string(),
                })
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));

        let request =
            Request::new("POST", "/api/scans").with_body(br#"{"domain":"a.test"}"#.to_vec());
        let response = app.handle(&request);
        assert_eq!(
            response.status,
            202,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
        let id = body["id"].as_str().expect("id").to_string();

        // Poll: the worker is a thread, so the assertion is on the end state.
        let mut status = String::new();
        for _ in 0..300 {
            if let Ok(Some(scan)) = jsscan_store::read_scan::load_scan_row(&store, &id) {
                status = scan.status.to_lowercase();
                if status == "done" || status == "error" {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert_eq!(status, "done", "the queued scan must run");
        let rows = jsscan_store::load_secrets(&store, &id).expect("load");
        assert_eq!(rows.len(), 1, "the worker scanned what it fetched");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn creating_a_scan_without_a_domain_is_400() {
        let path =
            std::env::temp_dir().join(format!("jsscan-create-bad-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store));

        let response = app.handle(&Request::new("POST", "/api/scans").with_body(b"{}".to_vec()));
        assert_eq!(response.status, 400);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_scans_route_refuses_the_wrong_method() {
        let app = App::new(None);
        let response = app.handle(&Request::new("PUT", "/api/scans"));
        assert_eq!(
            response.status, 405,
            "the store does not change the method rule"
        );
    }

    #[test]
    fn other_routes_still_go_through_the_table() {
        let app = App::new(None);
        assert_eq!(app.handle(&Request::new("GET", "/api/health")).status, 200);
        assert_eq!(app.handle(&Request::new("GET", "/api/nope")).status, 404);
        assert_eq!(handle(&Request::new("GET", "/api/health")).status, 200);
    }
}
