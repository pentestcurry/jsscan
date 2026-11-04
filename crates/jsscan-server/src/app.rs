//! Router with state: the store.
//!
//! The Go server's handlers are the contract, one for one: envelope keys, paging
//! defaults, and which empty list is `[]` and which is `null` all come from that code.
//! The stateless pieces (route table, `match_route`) live in the crate root, so a route
//! the table does not know is the router's answer, not a handler's.

use std::collections::HashMap;

use serde_json::{json, Value};

use jsscan_runner::{Job, Queue, ScanOptions};
use jsscan_store::{Store, UrlPageArgs};

use crate::stream::StreamPlan;
use crate::{match_route, scan_not_found, ui, Request, Response, ROUTES};

/// The server's state.
pub struct App {
    store: Option<Store>,
    queue: Option<std::sync::Arc<Queue>>,
    modules: jsscan_module::Registry,
    hub: jsscan_runner::Hub,
    /// The harness policy file the approve route writes. Go's default path, settable so
    /// a test or a deployment with a different tree does not write into the repo.
    policy_path: String,
    vdp_dumps_dir: String,
    /// The latest agent heartbeat and when it arrived.
    agent: crate::agent::SharedAgentState,
    /// One in-flight slot per LAN segment.
    net_guard: crate::netvapt_module::RunGuard,
    /// The optional Pi RPC supervisor; a model switch restarts its session.
    pi: std::sync::Mutex<Option<std::sync::Arc<crate::pi_supervisor::PiSupervisor>>>,
}

impl App {
    pub fn new(store: Option<Store>) -> Self {
        Self {
            store,
            queue: None,
            modules: crate::modules::registry(),
            hub: jsscan_runner::Hub::new(),
            policy_path: default_policy_path(),
            vdp_dumps_dir: Self::default_vdp_dumps_dir(),
            agent: crate::agent::shared(),
            net_guard: crate::netvapt_module::RunGuard::default(),
            pi: std::sync::Mutex::new(None),
        }
    }

    /// An app that can start scans, not just read them.
    pub fn with_queue(store: Store, queue: std::sync::Arc<Queue>) -> Self {
        Self {
            store: Some(store),
            queue: Some(queue),
            modules: crate::modules::registry(),
            hub: jsscan_runner::Hub::new(),
            policy_path: default_policy_path(),
            vdp_dumps_dir: Self::default_vdp_dumps_dir(),
            agent: crate::agent::shared(),
            net_guard: crate::netvapt_module::RunGuard::default(),
            pi: std::sync::Mutex::new(None),
        }
    }

    /// Attach the Pi supervisor; a model switch restarts its session.
    pub fn with_pi(mut self, pi: std::sync::Arc<crate::pi_supervisor::PiSupervisor>) -> Self {
        self.pi = std::sync::Mutex::new(Some(pi));
        self
    }

    /// The shared heartbeat state, for a supervisor built outside the app.
    pub fn agent_state(&self) -> crate::agent::SharedAgentState {
        self.agent.clone()
    }

    /// The policy file path this app writes and re-acks.
    pub fn policy_path(&self) -> &str {
        &self.policy_path
    }

    /// Where the platform scope dumps cache, the same layout the Go server keeps
    /// under its data directory.
    pub fn with_vdp_dumps_dir(mut self, path: &str) -> Self {
        self.vdp_dumps_dir = path.to_string();
        self
    }

    /// Share the hub the queue publishes to, so a live subscriber sees the same frames
    /// the store persists.
    pub fn with_hub(mut self, hub: jsscan_runner::Hub) -> Self {
        self.hub = hub;
        self
    }

    pub fn hub(&self) -> &jsscan_runner::Hub {
        &self.hub
    }

    /// Point the policy pen at another file (tests, and deployments with another tree).
    pub fn with_policy_path(mut self, path: &str) -> Self {
        self.policy_path = path.to_string();
        self
    }

    pub(crate) fn default_vdp_dumps_dir() -> String {
        "data/vdp".to_string()
    }

    /// One discovery GET, over the same session rules the evidence stage uses:
    /// certificates verified (public infrastructure, not a target), five
    /// same-host redirects, the attributable VDP agent.
    fn vdp_fetch(&self) -> impl jsscan_vdp::live::Fetch {
        struct SessionFetch;
        impl jsscan_vdp::live::Fetch for SessionFetch {
            fn get(&self, url: &str) -> Result<jsscan_vdp::live::FetchReply, String> {
                let mut session = jsscan_crawl::Session::new();
                let profile = jsscan_net::client::profile(jsscan_net::client::Stage::Evidence, 1);
                let fetched = session
                    .fetch(url, &profile, jsscan_vdp::live::USER_AGENT)
                    .map_err(|error| error.to_string())?;
                let content_type = fetched
                    .headers
                    .header("content-type")
                    .unwrap_or_default()
                    .to_string();
                Ok(jsscan_vdp::live::FetchReply {
                    status: fetched.status,
                    content_type,
                    body: fetched.body,
                })
            }
        }
        SessionFetch
    }

    pub(crate) fn store_ref(&self) -> Option<&Store> {
        self.store.as_ref()
    }

    /// Route a live request (SSE or JSONL), or say it is not one.
    pub fn stream(&self, request: &Request) -> Option<Result<StreamPlan, Response>> {
        crate::stream::plan(self, request)
    }

    #[allow(clippy::expect_used)]
    pub fn handle(&self, request: &Request) -> Response {
        // Go's ServeMux answers a HEAD with the GET handler's headers and no body;
        // the listener suppresses the bytes, the routing here just has to match.
        let method = if request.method.eq_ignore_ascii_case("HEAD") {
            "GET".to_string()
        } else {
            request.method.to_uppercase()
        };

        // Go serves the UI by prefix under /assets/ and redirects the bare prefix to the
        // slash form, so a mistyped link still lands on the listing.
        if request.path == "/assets" {
            return Response::text(301, "").with_header("location", "/assets/");
        }
        if let Some(asset_path) = request.path.strip_prefix("/assets/") {
            if method != "GET" {
                return method_not_allowed(&["GET"]);
            }
            return ui::asset(asset_path);
        }

        let Some((route, params, methods)) = match_route(ROUTES, &request.path) else {
            return Response::text(404, "404 page not found\n");
        };
        if !methods.iter().any(|allowed| *allowed == method) {
            return method_not_allowed(methods);
        }

        match route {
            "/" | "/scan/{}" | "/history" => ui::index(),
            "/api/health" => Response::json(200, json!({ "status": "ok" })),
            "/api/build" => Response::json(200, json!({ "build": ui::build_stamp() })),
            "/api/modules" => self.module_list(),
            "/api/m/netvapt/catalog" => Response::json(200, crate::knowledge::health()),
            "/api/m/netvapt/knowledge" => Response::json(200, crate::knowledge::health()),
            "/api/m/netvapt/knowledge/coverage" => {
                crate::knowledge::coverage_response(self.store.as_ref(), request)
            }
            "/api/m/netvapt/knowledge/gaps" => {
                crate::knowledge::gaps_response(self.store.as_ref(), request)
            }
            "/api/m/netvapt/knowledge/methods" => crate::knowledge::methods_response(),
            "/api/m/netvapt/intel" => crate::vapt_intel::lookup(request),
            "/api/m/netvapt/interfaces" => crate::netvapt_module::interfaces(),
            "/api/m/netvapt/profiles" => crate::netvapt_module::profiles(),
            "/api/m/netvapt/local-attribution" => crate::netvapt_module::local_attribution(),
            "/api/m/netvapt/engagements" => {
                if method == "POST" {
                    crate::vapt_assistant::create(self.store.as_ref(), request)
                } else {
                    crate::vapt_assistant::list(self.store.as_ref())
                }
            }
            "/api/m/netvapt/engagements/{}/checks/queue" => {
                if method == "POST" {
                    crate::vapt_queue::start(self.store.as_ref(), &params[0], request)
                } else {
                    crate::vapt_queue::status(&params[0])
                }
            }
            "/api/m/netvapt/engagements/{}/checks/queue/stop" => {
                if method == "POST" {
                    crate::vapt_queue::stop(&params[0])
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/analyze" => {
                if method == "POST" {
                    crate::vapt_assistant::analyze(self.store.as_ref(), &params[0], request)
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/assess" => {
                if method == "POST" {
                    let deep = request
                        .query
                        .iter()
                        .any(|(name, value)| name == "deep" && (value == "1" || value == "true"));
                    crate::vapt_assistant::assess(self.store.as_ref(), &params[0], deep)
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/authorization" => {
                if method == "POST" {
                    crate::vapt_assistant::set_authorization(
                        self.store.as_ref(),
                        &params[0],
                        request,
                    )
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/hypotheses/{}" => {
                if method == "POST" {
                    crate::vapt_assistant::set_hypothesis(
                        self.store.as_ref(),
                        &params[0],
                        &params[1],
                        request,
                    )
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/hypotheses/{}/run" => {
                if method == "POST" {
                    crate::vapt_assistant::run_check(self.store.as_ref(), &params[0], &params[1])
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/findings/{}/retest" => {
                if method == "POST" {
                    crate::vapt_assistant::retest_finding(
                        self.store.as_ref(),
                        &params[0],
                        &params[1],
                    )
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/findings/{}/status" => {
                if method == "POST" {
                    crate::vapt_assistant::set_finding_status(
                        self.store.as_ref(),
                        &params[0],
                        &params[1],
                        request,
                    )
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/report" => {
                crate::vapt_assistant::report(self.store.as_ref(), &params[0], request)
            }
            "/api/m/netvapt/engagements/{}/summary" => {
                crate::vapt_assistant::summary(self.store.as_ref(), &params[0])
            }
            "/api/m/netvapt/engagements/{}/summary.csv" => {
                crate::vapt_assistant::summary_csv(self.store.as_ref(), &params[0])
            }
            "/api/m/netvapt/engagements/{}" => {
                crate::vapt_assistant::get(self.store.as_ref(), &params[0])
            }
            "/api/m/netvapt/runs" => {
                if method == "POST" {
                    crate::netvapt_module::start_run(&self.net_guard, self.store.as_ref(), request)
                } else {
                    crate::netvapt_module::list_runs(self.store.as_ref(), request)
                }
            }
            "/api/m/netvapt/runs/{}/exclude" => {
                if method == "POST" {
                    crate::netvapt_module::set_host_scope(self.store.as_ref(), &params[0], request)
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/runs/{}/stop" => {
                if method == "POST" {
                    crate::netvapt_module::stop_run(self.store.as_ref(), &params[0])
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/runs/{}" => {
                if method == "DELETE" {
                    crate::netvapt_module::delete_run(self.store.as_ref(), &params[0])
                } else {
                    crate::netvapt_module::get_run(self.store.as_ref(), &params[0])
                }
            }
            "/api/tools" => crate::tools::handler(self.store.as_ref()),
            "/api/policy/proposal" => self.policy_proposal(request),
            "/api/policy/approve" => self.policy_approve(request),
            "/api/scans" => {
                if method == "POST" {
                    self.create_scan(request)
                } else {
                    self.scans(request)
                }
            }
            "/api/scans/delete" => self.bulk_delete(request),
            "/api/scans/{}" => {
                if method == "DELETE" {
                    self.delete_scan(&params[0])
                } else {
                    self.scan_shell(&params[0])
                }
            }
            "/api/scans/{}/urls" => self.urls(request, &params[0]),
            "/api/scans/{}/params" => self.params(request, &params[0]),
            "/api/scans/{}/secrets" => self.secrets(&params[0]),
            "/api/scans/{}/hosts" => self.hosts(&params[0]),
            "/api/scans/{}/names" => self.names(request, &params[0]),
            "/api/scans/{}/nuclei" => self.nuclei(&params[0]),
            "/api/scans/{}/authdiff" => self.authdiff(&params[0]),
            "/api/scans/{}/tls" => self.tls(&params[0]),
            "/api/scans/{}/fingerprint" => self.fingerprint(&params[0]),
            "/api/scans/{}/report" => self.report(&params[0]),
            "/api/scans/{}/render" => match &self.store {
                Some(store) => crate::render::handler(store, request, &params[0]),
                None => scan_not_found(),
            },
            "/api/scans/{}/diff" => match &self.store {
                Some(store) => crate::diff::handler(store, request, &params[0]),
                None => scan_not_found(),
            },
            "/api/scans/{}/scope" => self.scope_import(&params[0], &request.body),
            "/api/scans/{}/export" => match &self.store {
                Some(store) => crate::export::export(store, request, &params[0]),
                None => scan_not_found(),
            },
            "/api/scans/{}/exclude" => {
                if method == "POST" {
                    self.exclude(request, &params[0], false)
                } else {
                    self.clear_scope_list(&params[0], false)
                }
            }
            "/api/scans/{}/exclude-urls" => {
                if method == "POST" {
                    self.exclude(request, &params[0], true)
                } else {
                    self.clear_scope_list(&params[0], true)
                }
            }
            "/api/scans/{}/schedule" => self.patch_schedule(request, &params[0]),
            "/api/scans/{}/cancel" | "/api/scans/{}/stop" => self.cancel_scan(&params[0]),
            "/api/scans/{}/resume" => self.submit_existing(&params[0], "resuming", None, None),
            "/api/scans/{}/rescan" => self.submit_existing(&params[0], "rescanning", None, None),
            "/api/scans/{}/replay" => {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
                let outcome = crate::replay::run(
                    self.store.as_ref().expect("store checked"),
                    &params[0],
                    &body,
                );
                Response::json(outcome.status, outcome.body)
            }
            "/api/scans/{}/crawl" => {
                if method == "DELETE" {
                    self.clear_crawl(&params[0])
                } else {
                    self.submit_existing(&params[0], "crawling", Some("unlimited"), Some(request))
                }
            }
            "/api/scans/{}/findings" => self.findings(&params[0]),
            "/api/scans/{}/evidence" => self.evidence(request, &params[0]),
            "/api/scans/{}/evidence/collect" => match &self.store {
                Some(store) => crate::evidence_collect::handler(store, request, &params[0]),
                None => scan_not_found(),
            },
            "/api/scans/{}/evidence/verify" => match &self.store {
                Some(store) => crate::evidence_verify::handler(store, request, &params[0]),
                None => scan_not_found(),
            },
            "/api/scans/{}/module-exports" => self.module_exports(request, &params[0]),
            "/api/scans/{}/source-names" => self.source_names(&params[0]),
            "/api/scans/{}/verify-secrets" => self.verify_secrets(request, &params[0]),
            "/api/vdp" => self.vdp_list(),
            "/api/vdp/{}" => self.vdp_get(request, &params[0]),
            "/api/agent/events" => match method.as_str() {
                "POST" => self.agent_event_post(request),
                "DELETE" => self.agent_events_clear(request),
                _ => self.agent_events(request),
            },
            "/api/agent/state" => self.agent_snapshot(),
            "/api/agent/heartbeat" => self.agent_heartbeat(request),
            "/api/agent/model" => {
                if method == "POST" {
                    self.agent_model_set(request)
                } else {
                    self.agent_model_get(request)
                }
            }
            _ => Response::text(404, "404 page not found\n"),
        }
    }

    /// `GET /api/policy/proposal` — a reviewable draft from the stored record.
    ///
    /// Read-only: the draft lives in the response until the operator approves it. The
    /// handler carries no pen; approving is the separate POST.
    fn policy_proposal(&self, request: &Request) -> Response {
        let domain =
            jsscan_vdp::normalize_domain(&query_text(request, "domain").unwrap_or_default());
        if domain.is_empty() {
            return Response::json(400, json!({ "error": "empty domain" }));
        }
        let record = self.stored_vdp_record(&domain);
        let scans = self.estate_scan_count(&domain);
        let proposal = jsscan_harnesspolicy::build(&domain, record.as_ref(), scans);
        let has_current = std::path::Path::new(&self.policy_path).exists();

        Response::json(
            200,
            json!({
                "domain": domain,
                "policy_path": self.policy_path,
                "has_record": record.is_some(),
                "has_current": has_current,
                "proposal": proposal.text,
                "entries": proposal.entries,
                "notes": proposal.notes,
            }),
        )
    }

    /// `POST /api/policy/approve` — validate the edited draft and write it.
    ///
    /// The previous file, if any, is kept as `.prev`. Approval does not load the policy
    /// anywhere: the explicit gate-open moment stays in the agent extension.
    fn policy_approve(&self, request: &Request) -> Response {
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(error) => {
                return Response::json(
                    400,
                    json!({ "error": format!("invalid request body: {error}") }),
                )
            }
        };
        let text = body["text"].as_str().unwrap_or("");
        if let Err(error) = jsscan_harnesspolicy::validate(text) {
            return Response::json(400, json!({ "error": error.to_string() }));
        }
        let domain = body["domain"].as_str().unwrap_or("");
        if !domain.is_empty() {
            let want = jsscan_vdp::normalize_domain(domain);
            let got = jsscan_harnesspolicy::domain(text);
            if !want.is_empty() && !got.is_empty() && !got.eq_ignore_ascii_case(&want) {
                return Response::json(
                    400,
                    json!({
                        "error": format!(
                            "the policy's domain {got} does not match the request domain {want}"
                        )
                    }),
                );
            }
        }

        let backup = match jsscan_harnesspolicy::write(&self.policy_path, text) {
            Ok(backup) => backup,
            Err(error) => return internal(error),
        };
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(text.as_bytes());
        let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        Response::json(
            200,
            json!({
                "ok": true,
                "path": self.policy_path,
                "bytes": text.len(),
                "sha256": hash,
                "backup": backup
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
            }),
        )
    }

    /// The stored authorisation record, or `None` when nothing was discovered yet — a
    /// fact the draft reports rather than an error.
    fn stored_vdp_record(&self, domain: &str) -> Option<jsscan_vdp::Record> {
        let store = self.store.as_ref()?;
        let stored = store.get_vdp_record(domain).ok()??;
        serde_json::from_slice(&stored.record_json).ok()
    }

    /// Stored scans for the domain, the draft's context line.
    fn estate_scan_count(&self, domain: &str) -> i64 {
        let Some(store) = &self.store else {
            return 0;
        };
        store
            .list_scans()
            .map(|scans| {
                scans
                    .iter()
                    .filter(|scan| scan.domain.eq_ignore_ascii_case(domain))
                    .count() as i64
            })
            .unwrap_or(0)
    }

    /// `GET /api/modules` — the tool switcher's list.
    fn module_list(&self) -> Response {
        Response::json(
            200,
            json!({
                "brand": crate::modules::DEFAULT_BRAND,
                "modules": self.modules.descriptors(),
            }),
        )
    }

    /// `GET /api/scans` — the history list, a bare array as Go writes the slice.
    fn scans(&self, request: &Request) -> Response {
        let domain = query_text(request, "domain")
            .unwrap_or_default()
            .trim()
            .to_lowercase();

        let items = match &self.store {
            None => Vec::new(),
            Some(store) => {
                let listed = if domain.is_empty() {
                    store.list_scans()
                } else {
                    store.list_scans_by_domain(&domain)
                };
                match listed {
                    Ok(items) => items,
                    // A broken database is a 500 and says so; it is not "no scans".
                    Err(error) => return internal(error),
                }
            }
        };

        match serde_json::to_value(&items) {
            Ok(value) => Response::json(200, value),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}` — the shell, with the operator's own credentials dropped.
    fn scan_shell(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => Response::json(200, shell),
            Ok(None) => scan_not_found(),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/urls` — host-grouped by default, row-grouped on `group=url`.
    fn urls(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };

        let filter = query_text(request, "filter").unwrap_or_default();
        const FILTERS: [&str; 12] = [
            "",
            "all",
            "in_scope",
            "out_of_scope",
            "page",
            "js",
            "other",
            "route",
            "verified",
            "unverified",
            "config-probe",
            "ws-discovery",
        ];
        if !FILTERS.contains(&filter.as_str()) {
            return Response::json(400, json!({ "error": "invalid URI filter" }));
        }
        let filter = if filter.is_empty() {
            "in_scope".to_string()
        } else {
            filter
        };

        let sort = query_text(request, "sort").unwrap_or_default();
        if !matches!(sort.as_str(), "" | "count_asc" | "count_desc") {
            return Response::json(400, json!({ "error": "invalid URI sort" }));
        }

        let offset = query_i64(request, "offset", 0);
        let limit = query_i64(request, "limit", 100);
        let search = query_text(request, "q").unwrap_or_default();

        let url_excluded = match jsscan_store::load_url_exclusions(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let host_excluded = match jsscan_store::load_exclusions(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let hosts = match jsscan_store::load_hosts(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };

        let args = UrlPageArgs {
            scan_id: id,
            url_excluded: &url_excluded,
            host_excluded: &host_excluded,
            hosts: &hosts,
            offset,
            limit,
            filter: &filter,
            search: &search,
            sort: &sort,
        };
        let page = if query_text(request, "group").as_deref() == Some("url") {
            jsscan_store::get_url_page(store, &args)
        } else {
            jsscan_store::get_url_page_by_host(store, &args)
        };

        match page {
            Ok(page) => match serde_json::to_value(page) {
                Ok(value) => Response::json(200, value),
                Err(error) => internal(error),
            },
            Err(error) => {
                let message = error.to_string();
                if message.contains("scan not found") {
                    Response::json(404, json!({ "error": message }))
                } else {
                    internal(error)
                }
            }
        }
    }

    /// `GET /api/scans/{id}/params` — Go's paging envelope over a lean row shape.
    ///
    /// The wire row is nine fields, not the stored row: `bound`, `occurrences` and
    /// `value_kind` are scan-time facts the tab does not render, and the skeleton is
    /// the one thing the reader needs that the row does not store.
    fn params(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }

        let mut limit = query_i64(request, "limit", 100);
        if limit < 1 {
            limit = 100;
        }
        if limit > 500 {
            limit = 500;
        }
        let offset = query_i64(request, "offset", 0).max(0);
        let host_filter = query_text(request, "host").unwrap_or_default();
        let type_filter = query_text(request, "type").unwrap_or_default();

        let mut rows = match jsscan_store::load_params(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        if !host_filter.is_empty() {
            rows.retain(|row| row.host == host_filter);
        }
        if !type_filter.is_empty() {
            rows.retain(|row| row.param_type == type_filter);
        }

        let total = rows.len() as i64;
        let (offset, limit) = if query_text(request, "all").as_deref() == Some("1") {
            // The Parameters tab's read: the whole set, once, on tab open.
            (0, total)
        } else {
            (offset, limit)
        };
        let page: Vec<Value> = if query_text(request, "all").as_deref() == Some("1") {
            // Go's all=1 branch serialises the store rows themselves (with
            // occurrences and value_kind); the paged branch is the lean view.
            rows.into_iter()
                .map(|row| serde_json::to_value(row).unwrap_or(Value::Null))
                .collect()
        } else {
            rows.into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .map(|row| {
                    json!({
                        "scan_id": row.scan_id,
                        "host": row.host,
                        "param_name": row.param_name,
                        "source_url": row.source_url,
                        "param_type": row.param_type,
                        "http_method": row.http_method,
                        "endpoint": row.endpoint,
                        "body_shape": row.body_shape,
                        "skeleton": row.skeleton,
                    })
                })
                .collect()
        };

        Response::json(
            200,
            json!({
                "params": page,
                "total": total,
                "offset": offset,
                "limit": limit,
            }),
        )
    }

    /// `GET /api/scans/{id}/secrets` — rows verbatim, `total` the whole row count.
    fn secrets(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        match jsscan_store::load_secrets(store, id) {
            Ok(rows) => {
                let total = rows.len();
                Response::json(200, json!({ "secrets": rows, "total": total }))
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/hosts` — the rows the shell no longer carries.
    fn hosts(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        match jsscan_store::load_hosts(store, id) {
            Ok(rows) => {
                let total = rows.len();
                let rows: Vec<Value> = rows
                    .into_iter()
                    .map(|host| {
                        let mut value = serde_json::to_value(&host).unwrap_or(Value::Null);
                        if let Some(tls) = value.get_mut("tls_info") {
                            *tls = jsscan_core::tlsinfo::normalise(tls.take());
                        }
                        value
                    })
                    .collect();
                Response::json(200, json!({ "hosts": rows, "total": total }))
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/names` — filter and page in memory; `total` is the whole set.
    fn names(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }

        let query = query_text(request, "q")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let mut limit = query_i64(request, "limit", 1000);
        if limit < 1 {
            limit = 1000;
        }
        if limit > 5000 {
            limit = 5000;
        }
        let offset = query_i64(request, "offset", 0).max(0);

        let mut rows = match jsscan_store::load_names(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let total = rows.len();
        if !query.is_empty() {
            rows.retain(|row| row.name.to_lowercase().contains(&query));
        }
        let offset = (offset as usize).min(rows.len());
        rows = rows.into_iter().skip(offset).collect();
        rows.truncate(limit as usize);
        let matched = rows.len();

        Response::json(
            200,
            json!({ "names": rows, "total": total, "matched": matched }),
        )
    }

    /// `GET /api/scans/{id}/nuclei` — the stored summary plus the result rows.
    fn nuclei(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let rows = match jsscan_store::load_nuclei(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let summary = shell.get("nuclei").cloned().unwrap_or(Value::Null);
        // Go loads the rows into a nil slice when the table is empty, and a nil slice
        // marshals as null — the tab distinguishes that from "the stage never ran".
        let results = if rows.is_empty() {
            Value::Null
        } else {
            serde_json::to_value(&rows).unwrap_or(Value::Null)
        };
        Response::json(
            200,
            json!({
                "scan_id": id,
                "domain": shell.get("domain").cloned().unwrap_or(Value::Null),
                "nuclei": summary,
                "nuclei_results": results,
                "count": rows.len(),
            }),
        )
    }

    /// `GET /api/scans/{id}/authdiff` — a bare array, as Go writes the slice.
    fn authdiff(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        match jsscan_store::load_authdiff(store, id) {
            Ok(rows) => {
                let values: Vec<Value> = rows
                    .into_iter()
                    .map(|row| {
                        let mut value = serde_json::to_value(&row).unwrap_or(Value::Null);
                        if let Some(object) = value.as_object_mut() {
                            // Go's row carries scan_id; the store struct does not.
                            object.insert("scan_id".to_string(), json!(id));
                        }
                        value
                    })
                    .collect();
                Response::json(200, Value::Array(values))
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/tls` — hosts that have a parsed TLS record.
    fn tls(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let hosts = match jsscan_store::load_hosts(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let rows: Vec<Value> = hosts
            .into_iter()
            .filter_map(|host| {
                host.tls_info.map(|info| {
                    json!({
                        "host": host.host,
                        "tls_info": jsscan_core::tlsinfo::normalise(info),
                    })
                })
            })
            .collect();

        // Go's nil slice marshals to null, and the tab distinguishes "no TLS records"
        // from "the read failed" by the status, not by an empty array.
        let tls_hosts = if rows.is_empty() {
            Value::Null
        } else {
            Value::Array(rows)
        };
        let count = tls_hosts.as_array().map_or(0, Vec::len);
        Response::json(
            200,
            json!({
                "scan_id": id,
                "domain": shell.get("domain").cloned().unwrap_or(Value::Null),
                "tls_hosts": tls_hosts,
                "count": count,
            }),
        )
    }

    /// `GET /api/scans/{id}/fingerprint` — the counts a caching reader validates against.
    fn fingerprint(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        match jsscan_store::read_scan::scan_fingerprint(store, id) {
            Ok(Some(fingerprint)) => Response::json(200, fingerprint),
            Ok(None) => scan_not_found(),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/report` — the findings as markdown.
    fn report(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let domain = match jsscan_store::scan_domain(store, id) {
            Ok(Some(domain)) => domain,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let (findings, rollup) = match jsscan_store::load_findings_with_rollup(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let body = crate::report::render(&domain, id, &findings, &rollup);
        Response {
            status: 200,
            content_type: "text/markdown; charset=utf-8",
            headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    /// `POST /api/scans/{id}/scope` — merge a published scope file into the exclusions.
    fn scope_import(&self, id: &str, body: &[u8]) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        crate::scope_import::import(store, id, body)
    }

    /// `DELETE /api/scans/{id}` — remove the row and every scan-scoped table with it.
    ///
    /// A running scan is a conflict, not a delete: the worker still owns rows the cascade
    /// would pull out from under it.
    fn delete_scan(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        if self
            .queue
            .as_ref()
            .is_some_and(|queue| queue.is_running(id))
        {
            return Response::json(
                409,
                json!({ "error": "scan is running — stop it before deleting" }),
            );
        }
        match jsscan_store::delete_scan(store, id) {
            Ok(()) => Response::json(200, json!({ "id": id, "status": "deleted" })),
            Err(error) => internal(error),
        }
    }

    /// `POST /api/scans/delete` — several deletes in one request, with a per-id outcome so
    /// one running scan cannot fail the whole batch.
    fn bulk_delete(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(400, json!({ "error": "ids is required" }));
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let ids: Vec<String> = body["ids"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|entry| entry.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() {
            return Response::json(400, json!({ "error": "ids is required" }));
        }

        let mut deleted: Vec<String> = Vec::new();
        let mut skipped = serde_json::Map::new();
        for id in ids {
            if self
                .queue
                .as_ref()
                .is_some_and(|queue| queue.is_running(&id))
            {
                skipped.insert(id, json!("scan is running — stop it before deleting"));
                continue;
            }
            match jsscan_store::delete_scan(store, &id) {
                Ok(()) => deleted.push(id),
                Err(error) => {
                    skipped.insert(id, json!(error.to_string()));
                }
            }
        }

        let mut response = json!({ "deleted": deleted });
        if !skipped.is_empty() {
            response["skipped"] = Value::Object(skipped);
        }
        Response::json(200, response)
    }

    /// `DELETE /api/scans/{id}/crawl` — drop the crawl output so a fresh one can start.
    ///
    /// A running crawl is a conflict: clearing rows under a live crawl would make the run
    /// write into a half-deleted set. A scan stopped mid-crawl returns to `done`, because a
    /// cleared scan with no crawl is a finished scan, not a stopped one.
    fn clear_crawl(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if self
            .queue
            .as_ref()
            .is_some_and(|queue| queue.is_running(id))
        {
            return Response::json(409, json!({ "error": "stop the crawl before clearing" }));
        }
        if !exists(store, id) {
            return scan_not_found();
        }
        if let Err(error) = jsscan_store::clear_crawl(store, id) {
            return internal(error);
        }
        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let status = shell["status"].as_str().unwrap_or("").to_lowercase();
        if status == "stopped" || status == "cancelled" {
            let _ = store.clear_stopped_stage(id);
            let _ = store.set_status(id, jsscan_core::model::Status::Done, "");
            return self.shell_response(store, id);
        }
        Response::json(200, shell)
    }

    /// `POST /api/scans/{id}/cancel` and `/stop` — ask the worker to stop.
    ///
    /// A running scan's token is flipped and the pipeline ends as `stopped` with its
    /// partial data. A scan that says it is running but has no token — a restart, or a
    /// queued row — is force-stopped here, because a stop for an unknown id would be a
    /// lie about work that is not happening.
    fn cancel_scan(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let scan = match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => scan,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        if self.queue.as_ref().is_some_and(|queue| queue.cancel(id)) {
            return Response::json(200, json!({ "status": "stopping" }));
        }

        let status = scan.status.to_lowercase();
        if matches!(
            status.as_str(),
            "queued" | "enumerating" | "probing" | "crawling"
        ) {
            let stage = if scan.stopped_stage.is_empty() {
                if status == "queued" {
                    "enumerating".to_string()
                } else {
                    status.clone()
                }
            } else {
                scan.stopped_stage.clone()
            };
            let _ = store.set_stopped_stage(id, &stage);
            let _ = store.set_status(
                id,
                jsscan_core::model::Status::Stopped,
                "stopped — partial data kept",
            );
            let _ = store.set_progress(
                id,
                &jsscan_core::model::Event {
                    stage: "stopped".into(),
                    pct: 100,
                    message: "stopped — partial data kept".into(),
                    done: true,
                    error: String::new(),
                },
            );
            return Response::json(200, json!({ "status": "stopping" }));
        }

        Response::json(
            409,
            json!({ "error": format!("scan is not running (status={})", scan.status) }),
        )
    }

    /// Queue a fresh run of an existing scan: resume, rescan and the crawl-only start all
    /// share it. The seeds are the scan's alive hosts, with the apex as the fallback so a
    /// scan whose hosts were never probed still has somewhere to begin.
    fn submit_existing(
        &self,
        id: &str,
        status: &str,
        mode: Option<&str>,
        request: Option<&Request>,
    ) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let mut scan = match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => scan,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };

        // The URI page's toggles arrive with the crawl request. Persist them on
        // the scan before queueing, because the worker reads its flags from the
        // stored row — a toggle that only lived in this request would be lost.
        if let Some(request) = request {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            fn apply_bool(body: &Value, key: &str, field: &mut bool) -> bool {
                match body.get(key).and_then(Value::as_bool) {
                    Some(value) if *field != value => {
                        *field = value;
                        true
                    }
                    _ => false,
                }
            }
            let mut changed = false;
            changed |= apply_bool(&body, "unlimited", &mut scan.options.unlimited);
            changed |= apply_bool(&body, "ignore_robots", &mut scan.options.ignore_robots);
            changed |= apply_bool(
                &body,
                "fetch_external_scripts",
                &mut scan.options.fetch_external_scripts,
            );
            changed |= apply_bool(&body, "auth_diff", &mut scan.options.auth_diff);
            changed |= apply_bool(&body, "verify_secrets", &mut scan.options.verify_secrets);
            changed |= apply_bool(
                &body,
                "probe_websockets",
                &mut scan.options.probe_websockets,
            );
            changed |= apply_bool(&body, "confirm_signals", &mut scan.options.confirm_signals);
            if let Some(run_nuclei) = body.get("nuclei").and_then(Value::as_bool) {
                let skip = !run_nuclei;
                if scan.options.skip_nuclei != skip {
                    scan.options.skip_nuclei = skip;
                    changed = true;
                }
            }
            if changed {
                if let Err(error) = store.set_scan_options(id, &scan.options) {
                    return internal(error);
                }
            }
        }
        let Some(queue) = &self.queue else {
            return Response::json(503, json!({ "error": "no worker configured" }));
        };

        // Go's runner refuses work for a scan that is already running, and a resume
        // is only meaningful for a run that stopped: anything else is a conflict,
        // not a fresh start wearing the same id.
        if queue.is_running(id) {
            return Response::json(409, json!({ "error": "scan is already running" }));
        }
        if status == "resuming" {
            let resumeable = matches!(scan.status.as_str(), "stopped" | "cancelled");
            if !resumeable {
                return Response::json(
                    409,
                    json!({ "error": format!("nothing to resume (status={})", scan.status) }),
                );
            }
        }

        let mut seeds: Vec<String> = jsscan_store::load_hosts(store, id)
            .unwrap_or_default()
            .into_iter()
            .filter(|host| host.status == "alive" && !host.out_of_scope)
            .map(|host| format!("https://{}/", host.host))
            .collect();
        if seeds.is_empty() {
            seeds.push(format!("https://{}/", scan.domain));
        }

        let job = Job {
            scan_id: id.to_string(),
            options: ScanOptions {
                domain: scan.domain.clone(),
                max_requests: std::env::var("JSSCAN_MAX_REQUESTS")
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(500),
                // The UI no longer offers a picker: it sends every available
                // source/tool, so a non-empty list means "enumerate". A crawl-only
                // start goes straight to the crawl; re-running the enumerators
                // there would make the URI page's Crawl button wait on eight tools.
                enumerate: status != "crawling"
                    && (!scan.options.sources.is_empty()
                        || !scan.options.tools.is_empty()
                        || std::env::var("JSSCAN_ENUM").is_ok()),
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                // A resume of an opted-in scan keeps asking the archive.
                archived_bundles: scan.options.archived_bundles,
            },
            seeds,
        };
        if !queue.submit(job) {
            return Response::json(503, json!({ "error": "worker gone" }));
        }

        let mut body = json!({ "id": id, "status": status });
        if let Some(mode) = mode {
            body["mode"] = json!(mode);
        }
        Response::json(202, body)
    }

    /// `POST /api/scans/{id}/exclude` and `/exclude-urls`: replace the scan's scope list.
    ///
    /// The body carries structured entries and/or pasted text; both go through the same
    /// paste parser, so a host list pasted as a numbered document lands identically to one
    /// sent as JSON. The list is replaced, not merged — the endpoint's name says "set",
    /// and the scope-import route exists for merging.
    fn exclude(&self, request: &Request, id: &str, urls: bool) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let text = body["text"].as_str().unwrap_or("");
        let list_key = if urls { "patterns" } else { "hosts" };
        let mut values: Vec<String> = body[list_key]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|entry| entry.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let parsed = if urls {
            if !text.is_empty() {
                values.extend(jsscan_store::parse_url_exclude_text(text));
            }
            jsscan_store::parse_url_exclude_text(&values.join("\n"))
        } else {
            if !text.is_empty() {
                values.extend(jsscan_store::parse_exclude_text(text));
            }
            jsscan_store::parse_exclude_text(&values.join("\n"))
        };

        if !exists(store, id) {
            return scan_not_found();
        }
        let written = if urls {
            store.set_url_exclusions(id, &parsed)
        } else {
            store.set_exclusions(id, &parsed)
        };
        if let Err(error) = written {
            return internal(error);
        }
        self.shell_response(store, id)
    }

    /// `DELETE` on either exclusion list: clear it, then answer with the shell.
    fn clear_scope_list(&self, id: &str, urls: bool) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let cleared = if urls {
            store.set_url_exclusions(id, &[])
        } else {
            store.set_exclusions(id, &[])
        };
        if let Err(error) = cleared {
            return internal(error);
        }
        self.shell_response(store, id)
    }

    /// `PATCH /api/scans/{id}/schedule` — edit monitoring settings in place.
    ///
    /// Clearing the interval clears the monitor outright; a paused flag on a scan that no
    /// longer recurs would only confuse the history badge.
    fn patch_schedule(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };

        let interval_override = match optional_i64(&body, "schedule_interval_min") {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let paused_override = match optional_bool(&body, "schedule_paused") {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let webhook_override = match optional_string(&body, "webhook_url") {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };

        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let options = shell.get("options").cloned().unwrap_or(Value::Null);
        let mut interval = options["schedule_interval_min"].as_i64().unwrap_or(0);
        let mut paused = options["schedule_paused"].as_bool().unwrap_or(false);
        let mut webhook = options["webhook_url"].as_str().unwrap_or("").to_string();

        if let Some(value) = interval_override {
            if value < 0 {
                return Response::json(
                    400,
                    json!({ "error": "schedule_interval_min cannot be negative" }),
                );
            }
            interval = value;
        }
        if let Some(value) = paused_override {
            paused = value;
        }
        if let Some(value) = webhook_override {
            webhook = value;
        }
        if interval <= 0 {
            paused = false;
        }

        if let Err(error) = store.set_scan_schedule(id, interval as u32, paused, &webhook) {
            return internal(error);
        }
        self.shell_response(store, id)
    }

    /// Answer with the scan shell, the shape every mutation that touches scope returns.
    fn shell_response(&self, store: &Store, id: &str) -> Response {
        match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => Response::json(200, shell),
            Ok(None) => scan_not_found(),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/findings` — collapsed rows plus the estate rollup.
    fn findings(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let domain = match jsscan_store::scan_domain(store, id) {
            Ok(Some(domain)) => domain,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        match jsscan_store::load_findings_with_rollup(store, id) {
            Ok((findings, rollup)) => Response::json(
                200,
                json!({
                    "scan_id": id,
                    "domain": domain,
                    "findings": findings,
                    "rollup": rollup,
                    "count": findings.len(),
                }),
            ),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/evidence` — one filtered page plus the roll-up.
    fn evidence(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        match jsscan_store::scan_domain(store, id) {
            Ok(Some(_)) => {}
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        }

        let filter = jsscan_store::EvidenceFilter {
            source: query_text(request, "source")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            host: query_text(request, "host")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            kind: query_text(request, "kind")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            query: query_text(request, "q").unwrap_or_default(),
            // The handler echoes the requested bounds; the store clamps what it uses.
            limit: query_i64(request, "limit", 200),
            offset: query_i64(request, "offset", 0),
            include_detail: matches!(query_text(request, "detail").as_deref(), Some("1"))
                || matches!(query_text(request, "raw").as_deref(), Some("1")),
            only_unverified: false,
        };

        let (rows, total) = match jsscan_store::get_evidence(store, id, &filter) {
            Ok(page) => page,
            Err(error) => return internal(error),
        };
        let summary = match jsscan_store::get_evidence_summary(store, id) {
            Ok(summary) => summary,
            Err(error) => return internal(error),
        };
        let auth_configured = jsscan_store::auth_configured(store, id).unwrap_or(false);

        Response::json(
            200,
            json!({
                "scan_id": id,
                "summary": summary,
                "rows": rows,
                "total": total,
                "offset": filter.offset,
                "limit": filter.limit,
                "auth_configured": auth_configured,
            }),
        )
    }

    /// `GET /api/scans/{id}/module-exports` — structure facts, bounded at the read.
    fn module_exports(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        let mut limit = query_i64(request, "limit", 1000);
        if limit < 1 {
            limit = 1000;
        }
        if limit > 5000 {
            limit = 5000;
        }
        match jsscan_store::load_module_exports(store, id) {
            Ok(mut rows) => {
                let total = rows.len();
                rows.truncate(limit as usize);
                Response::json(200, json!({ "rows": rows, "total": total }))
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/source-names` — identifiers grouped by the map they came from.
    fn source_names(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        let rows = match jsscan_store::load_source_names(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };

        let total = rows.len();
        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, (String, Vec<String>)> = HashMap::new();
        for row in &rows {
            let source_url = row["source_url"].as_str().unwrap_or_default().to_string();
            let host = row["host"].as_str().unwrap_or_default().to_string();
            let name = row["name"].as_str().unwrap_or_default().to_string();
            let entry = groups.entry(source_url.clone()).or_insert_with(|| {
                order.push(source_url.clone());
                (host, Vec::new())
            });
            entry.1.push(name);
        }

        let maps: Vec<Value> = order
            .into_iter()
            .filter_map(|source_url| {
                groups.remove(&source_url).map(|(host, names)| {
                    json!({
                        "host": host,
                        "source_url": source_url,
                        "count": names.len(),
                        "names": names,
                    })
                })
            })
            .collect();

        Response::json(200, json!({ "maps": maps, "total": total }))
    }

    /// `GET /api/vdp` — domains with a stored authorisation record.
    fn vdp_list(&self) -> Response {
        let Some(store) = &self.store else {
            return Response::json(200, json!({ "records": [] }));
        };
        match store.list_vdp_records() {
            Ok(records) => Response::json(200, json!({ "records": records })),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/vdp/{domain}` — the stored authorisation record. A lookup runs when
    /// nothing is stored or `refresh=1` is given; the result is stored so the next
    /// read is local. A GET is safe here: a lookup only reads public policy pages
    /// (bounded) and writes the discovery record itself — no target state is touched.
    fn vdp_get(&self, request: &Request, domain: &str) -> Response {
        let domain = normalize_domain(domain);
        if domain.is_empty() {
            return Response::json(400, json!({ "error": "empty domain" }));
        }
        let Some(store) = &self.store else {
            return Response::json(503, json!({ "error": "no store configured" }));
        };
        if query_text(request, "refresh").as_deref() != Some("1") {
            match store.get_vdp_record(&domain) {
                Ok(Some(record)) => {
                    let body: Value =
                        serde_json::from_slice(&record.record_json).unwrap_or(Value::Null);
                    return Response::json(
                        200,
                        json!({
                            "domain": domain,
                            "verdict": record.verdict,
                            "fetched_at": record.fetched_at,
                            "source": "stored",
                            "record": body,
                        }),
                    );
                }
                Ok(None) => {}
                Err(error) => return internal(error),
            }
        }

        let record = jsscan_vdp::live::lookup(
            &self.vdp_fetch(),
            &domain,
            &jsscan_vdp::live::LookupOptions {
                dumps_dir: Some(self.vdp_dumps_dir.clone()),
                probe: true,
                ..jsscan_vdp::live::LookupOptions::default()
            },
        );
        let verdict = record.verdict();
        let fetched_at = record.fetched_at.clone();
        let body = match serde_json::to_value(&record) {
            Ok(body) => body,
            Err(error) => return internal(error.to_string()),
        };
        let record_bytes = serde_json::to_vec(&body).unwrap_or_default();
        if let Err(error) = store.save_vdp_record(&domain, verdict, &fetched_at, &record_bytes) {
            // The lookup ran; a failed save is logged-shaped into the response's
            // source marker the next read will redo the work anyway.
            eprintln!("save vdp record {domain}: {error}");
        }
        Response::json(
            200,
            json!({
                "domain": domain,
                "verdict": verdict,
                "fetched_at": fetched_at,
                "source": "live",
                "record": body,
            }),
        )
    }

    /// `GET /api/agent/state` — the supervision snapshot, clock-derived.
    fn agent_snapshot(&self) -> Response {
        let state = self
            .agent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Response::json(200, state.snapshot(std::time::Instant::now()))
    }

    /// `POST /api/agent/heartbeat` — the extension's ten-second report.
    fn agent_heartbeat(&self, request: &Request) -> Response {
        let heartbeat: crate::agent::AgentHeartbeat = match serde_json::from_slice(&request.body) {
            Ok(heartbeat) => heartbeat,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let heartbeat = crate::agent::sanitise(heartbeat);
        let mut state = self
            .agent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.record(heartbeat, std::time::Instant::now());
        Response::json(200, json!({ "ok": true }))
    }

    /// `GET /api/agent/model` — the stored selection; `?models=1` also asks the
    /// provider for its live list.
    fn agent_model_get(&self, request: &Request) -> Response {
        let dir = match jsscan_pimodel::dir() {
            Ok(dir) => dir,
            Err(error) => return internal(error),
        };
        let selection = match jsscan_pimodel::current(&dir) {
            Ok(selection) => selection,
            Err(error) => return internal(error),
        };
        let provider = selection.provider.clone();
        let mut payload = json!({ "scan_id": "", "selection": selection });
        if query_text(request, "models").as_deref() == Some("1") {
            match crate::agent_models::list(&dir, &provider, "") {
                Ok(models) => payload["models"] = json!(models),
                Err(error) => payload["models_error"] = json!(error),
            }
        }
        Response::json(200, payload)
    }

    /// `POST /api/agent/model` — write the choice and answer the stored selection.
    fn agent_model_set(&self, request: &Request) -> Response {
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let provider = body["provider"].as_str().unwrap_or("").trim();
        let model = body["model"].as_str().unwrap_or("").trim();
        let api_key = body["api_key"].as_str().unwrap_or("").trim();
        let dir = match jsscan_pimodel::dir() {
            Ok(dir) => dir,
            Err(error) => return internal(error),
        };
        if let Err(error) = jsscan_pimodel::apply(&dir, provider, model, api_key) {
            return Response::json(400, json!({ "error": error.to_string() }));
        }
        if let Some(pi) = self
            .pi
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            pi.restart_with_model(model);
        }
        let selection = match jsscan_pimodel::current(&dir) {
            Ok(selection) => selection,
            Err(error) => return internal(error),
        };
        let message = selection.message.unwrap_or_default();
        let local = selection.local;
        Response::json(
            200,
            json!({
                "selection": selection,
                // No supervisor is ported, so there is no session to restart.
                "restarted": false,
                "message": message,
                "local": local,
            }),
        )
    }

    /// `POST /api/agent/events` — one activity record, validated then bounded.
    fn agent_event_post(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(500, json!({ "error": "no store configured" }));
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let kind = body["kind"].as_str().unwrap_or("").trim().to_lowercase();
        if !valid_agent_kind(&kind) {
            return Response::json(400, json!({ "error": "kind must match [a-z0-9_-]{1,40}" }));
        }
        let data = body.get("data").cloned().filter(|value| !value.is_null());
        if let Some(value) = &data {
            if value.to_string().len() > 16 * 1024 {
                return Response::json(
                    400,
                    json!({ "error": "event data too large (16 KiB max)" }),
                );
            }
        }
        let session_id = crate::agent::trim_chars(body["session_id"].as_str().unwrap_or(""), 64);
        let msg = crate::agent::trim_chars(body["msg"].as_str().unwrap_or(""), 4000);
        let event = jsscan_store::AgentEvent {
            id: 0,
            ts: String::new(),
            session_id,
            kind,
            msg,
            data,
        };
        match store.insert_agent_event(&event) {
            Ok(id) => Response::json(200, json!({ "id": id })),
            Err(error) => internal(error),
        }
    }

    /// `DELETE /api/agent/events` — the whole log, or one session's rows.
    fn agent_events_clear(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(200, json!({ "deleted": 0 }));
        };
        let session_id = query_text(request, "session_id").unwrap_or_default();
        match store.clear_agent_events(session_id.trim()) {
            Ok(deleted) => Response::json(200, json!({ "deleted": deleted })),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/agent/events` — the bounded log, oldest first.
    fn agent_events(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(200, json!([]));
        };
        let limit = query_i64(request, "limit", 250).clamp(1, 1000) as usize;
        match store.list_agent_events(limit) {
            Ok(events) => {
                let rows: Vec<Value> = events
                    .into_iter()
                    .map(|event| {
                        let mut row = serde_json::Map::new();
                        row.insert("id".into(), json!(event.id));
                        row.insert("ts".into(), json!(event.ts));
                        if !event.session_id.is_empty() {
                            row.insert("session_id".into(), json!(event.session_id));
                        }
                        row.insert("kind".into(), json!(event.kind));
                        row.insert("msg".into(), json!(event.msg));
                        if let Some(data) = event.data {
                            row.insert("data".into(), data);
                        }
                        Value::Object(row)
                    })
                    .collect();
                Response::json(200, Value::Array(rows))
            }
            Err(error) => internal(error),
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
            return scan_not_found();
        };
        match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
            Ok(Some(_)) => {}
        }

        if let Err(error) = jsscan_runner::verify::verify_scan_live(store, id) {
            return Response::json(500, json!({ "error": error }));
        }
        let (checked, verified, not_confirmed) =
            match jsscan_store::secret_verdict_counts(store, id) {
                Ok(counts) => counts,
                Err(error) => return internal(error),
            };
        let scan = match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => scan,
            // The row was here a moment ago. A reader that vanished mid-request is a
            // broken store, not a missing scan, and saying 404 would hide that.
            Ok(None) => {
                return Response::json(500, json!({ "error": "scan vanished during verification" }))
            }
            Err(error) => return internal(error),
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
            Err(error) => internal(error),
        }
    }

    /// `POST /api/scans` — create the row and answer. The scan itself is not started
    /// here: there is no supervisor to run it, and a thread that dies silently is a
    /// scan that looks queued forever.
    fn create_scan(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(503, json!({ "error": "no store configured" }));
        };

        let body: Value = match serde_json::from_slice(&request.body) {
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
        // The domain names files in exports (`{domain}.json`) and flows into
        // response headers: CR/LF or a quote would split the header or inject a
        // filename. Go lowercases at this door; this port also refuses everything
        // outside the characters a hostname can carry.
        if !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Response::json(
                400,
                json!({ "error": "domain contains invalid characters" }),
            );
        }

        let id = format!("scan-{}", next_id());
        // Store every option the request carried: unlimited, the nuclei opt-out,
        // source/tool lists, crawl flags and tuning all live in this object.
        let mut options: jsscan_core::model::Options = match serde_json::from_slice(&request.body) {
            Ok(options) => options,
            Err(error) => return Response::json(400, json!({ "error": error.to_string() })),
        };
        options.domain = domain.clone();
        // Go pins the jsdetect pack at create time; the export JSON carries it.
        options.knowledge_version = crate::knowledge::load().knowledge_version.clone();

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
                            enumerate: !options.sources.is_empty()
                                || !options.tools.is_empty()
                                || std::env::var("JSSCAN_ENUM").is_ok(),
                            auth_headers: Vec::new(),
                            second_headers: Vec::new(),
                            archived_bundles: options.archived_bundles,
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
            Err(error) => internal(error),
        }
    }
}

/// A nullable numeric field: absent and null mean "leave it alone"; a wrong type is a
/// malformed body, which is what Go's `*int` decode reports.
fn optional_i64(body: &Value, key: &str) -> Result<Option<i64>, ()> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_i64().map(Some).ok_or(()),
        Some(_) => Err(()),
    }
}

fn optional_bool(body: &Value, key: &str) -> Result<Option<bool>, ()> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(()),
    }
}

fn optional_string(body: &Value, key: &str) -> Result<Option<String>, ()> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(()),
    }
}

/// Go's `^[a-z0-9_-]{1,40}$` for an event kind.
fn valid_agent_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 40
        && kind.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

fn default_policy_path() -> String {
    std::env::var("JSSCAN_POLICY")
        .ok()
        .filter(|path| !path.trim().is_empty())
        .unwrap_or_else(|| "harness/policy/jsscan.policy.md".to_string())
}

fn exists(store: &Store, id: &str) -> bool {
    store.scan_exists(id).unwrap_or(false)
}

fn internal(error: impl std::fmt::Display) -> Response {
    Response::json(500, json!({ "error": error.to_string() }))
}

fn method_not_allowed(methods: &[&str]) -> Response {
    Response::text(405, "405 Method Not Allowed\n").with_header("allow", &methods.join(", "))
}

/// `NormalizeDomain`: lowercase, strip scheme, path, port and a trailing dot.
fn normalize_domain(text: &str) -> String {
    let mut domain = text.trim().to_lowercase();
    if let Some(index) = domain.find("://") {
        domain = domain[index + 3..].to_string();
    }
    if let Some(index) = domain.find(['/', '?', '#']) {
        domain.truncate(index);
    }
    if let Some((host, port)) = domain.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            domain = host.to_string();
        }
    }
    domain.trim_end_matches('.').to_string()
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

fn query_i64(request: &Request, name: &str, fallback: i64) -> i64 {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(fallback)
}

fn query_text(request: &Request, name: &str) -> Option<String> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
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
        assert_eq!(
            body,
            json!([]),
            "Go writes the slice directly, not an envelope"
        );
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
        assert_eq!(body, json!([]));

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
    fn an_unknown_scan_is_404_on_every_child_route() {
        let path = std::env::temp_dir().join(format!("jsscan-child-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store));

        for kind in [
            "urls",
            "secrets",
            "params",
            "hosts",
            "names",
            "nuclei",
            "authdiff",
            "source-names",
            "module-exports",
        ] {
            let response = app.handle(&Request::new("GET", &format!("/api/scans/s1/{kind}")));
            assert_eq!(
                response.status,
                404,
                "{kind}: {}",
                String::from_utf8_lossy(&response.body)
            );
        }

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
            std::sync::Arc::new(|_url, _headers| {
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

    #[test]
    fn the_exclusion_routes_replace_and_clear_the_list() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        let app = App::new(Some(store.clone()));

        let body = json!({"hosts": ["A.Example"], "text": "1. b.example\n2. c.example"});
        let response = app.handle(
            &Request::new("POST", "/api/scans/s1/exclude").with_body(body.to_string().into_bytes()),
        );
        assert_eq!(response.status, 200);
        let shell: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(
            shell["excluded"],
            json!(["a.example", "b.example", "c.example"]),
            "structured entries and pasted text go through the same parser"
        );

        let cleared = app.handle(&Request::new("DELETE", "/api/scans/s1/exclude"));
        assert_eq!(cleared.status, 200);
        let shell: Value = serde_json::from_slice(&cleared.body).expect("json");
        assert!(shell.get("excluded").is_none(), "an empty list is omitted");
    }

    #[test]
    fn url_exclusions_keep_their_paths() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        let app = App::new(Some(store));

        let body = json!({"patterns": ["https://a.test/private/"]});
        let response = app.handle(
            &Request::new("POST", "/api/scans/s1/exclude-urls")
                .with_body(body.to_string().into_bytes()),
        );
        assert_eq!(response.status, 200);
        let shell: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(shell["url_excluded"], json!(["https://a.test/private"]));
    }

    #[test]
    fn the_schedule_patch_merges_and_clears() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        let app = App::new(Some(store));

        let response = app.handle(&Request::new("PATCH", "/api/scans/s1/schedule").with_body(
            br#"{"schedule_interval_min": 90, "webhook_url": "https://hooks.example/x"}"#.to_vec(),
        ));
        assert_eq!(response.status, 200);
        let shell: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(shell["options"]["schedule_interval_min"], 90);
        assert_eq!(shell["options"]["webhook_url"], "https://hooks.example/x");

        let negative = app.handle(
            &Request::new("PATCH", "/api/scans/s1/schedule")
                .with_body(br#"{"schedule_interval_min": -1}"#.to_vec()),
        );
        assert_eq!(negative.status, 400);

        // Clearing the interval also clears the paused flag: a monitor that no longer
        // recurs must not read as paused.
        let paused_first = app.handle(
            &Request::new("PATCH", "/api/scans/s1/schedule")
                .with_body(br#"{"schedule_paused": true}"#.to_vec()),
        );
        assert_eq!(paused_first.status, 200);
        let cleared = app.handle(
            &Request::new("PATCH", "/api/scans/s1/schedule")
                .with_body(br#"{"schedule_interval_min": 0}"#.to_vec()),
        );
        let shell: Value = serde_json::from_slice(&cleared.body).expect("json");
        assert!(
            !shell["options"]["schedule_paused"]
                .as_bool()
                .unwrap_or(false),
            "clearing the interval clears the paused flag"
        );
    }

    #[test]
    fn scope_mutations_on_an_unknown_scan_are_404() {
        let app = App::new(None);
        assert_eq!(
            app.handle(
                &Request::new("POST", "/api/scans/missing/exclude")
                    .with_body(br#"{"hosts":["a.example"]}"#.to_vec())
            )
            .status,
            404
        );
        assert_eq!(
            app.handle(
                &Request::new("PATCH", "/api/scans/missing/schedule").with_body(b"{}".to_vec())
            )
            .status,
            404
        );
    }

    #[test]
    fn deleting_a_scan_removes_it_and_a_missing_one_is_404() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store.create_scan("s2", &options).expect("create");
        let app = App::new(Some(store.clone()));

        let response = app.handle(&Request::new("DELETE", "/api/scans/s1"));
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["status"], "deleted");
        assert!(!store.scan_exists("s1").expect("exists"));
        assert!(
            store.scan_exists("s2").expect("exists"),
            "the other scan stays"
        );

        assert_eq!(
            app.handle(&Request::new("DELETE", "/api/scans/missing"))
                .status,
            404
        );
    }

    #[test]
    fn bulk_delete_reports_each_id_and_skips_the_missing_one() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("a1", &options).expect("a1");
        store.create_scan("a2", &options).expect("a2");
        let app = App::new(Some(store.clone()));

        let body = json!({"ids": ["a1", "missing"]});
        let response = app.handle(
            &Request::new("POST", "/api/scans/delete").with_body(body.to_string().into_bytes()),
        );
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["deleted"], json!(["a1"]));
        assert_eq!(body["skipped"]["missing"], "scan not found");
        assert!(
            store.scan_exists("a2").expect("exists"),
            "unlisted scans stay"
        );

        let empty = app.handle(
            &Request::new("POST", "/api/scans/delete").with_body(br#"{"ids":[]}"#.to_vec()),
        );
        assert_eq!(empty.status, 400);
    }

    #[test]
    fn the_policy_proposal_drafts_from_estate_defaults_without_a_record() {
        let app = App::new(None);
        let missing = app.handle(&Request::new("GET", "/api/policy/proposal"));
        assert_eq!(missing.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&missing.body).expect("json")["error"],
            "empty domain"
        );

        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "example.com"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        let app =
            App::new(Some(store)).with_policy_path(&format!("{}/policy.md", dir.path().display()));

        let response = app.handle(&Request::new(
            "GET",
            "/api/policy/proposal?domain=Example.COM",
        ));
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["domain"], "example.com");
        assert_eq!(body["has_record"], false);
        assert_eq!(body["has_current"], false);
        assert_eq!(body["entries"][0]["value"], "*.example.com");
        assert!(body["proposal"]
            .as_str()
            .expect("text")
            .contains("```policy-json v1"));
        assert!(!body["notes"].as_array().expect("notes").is_empty());
    }

    #[test]
    fn approving_writes_the_file_and_keeps_one_generation() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let path = format!("{}/nested/policy.md", dir.path().display());
        let app = App::new(None).with_policy_path(&path);

        let draft = app.handle(&Request::new(
            "GET",
            "/api/policy/proposal?domain=example.com",
        ));
        let draft: Value = serde_json::from_slice(&draft.body).expect("json");
        let text = draft["proposal"].as_str().expect("text").to_string();

        let approve = |text: &str| {
            app.handle(
                &Request::new("POST", "/api/policy/approve").with_body(
                    json!({"domain": "example.com", "text": text})
                        .to_string()
                        .into_bytes(),
                ),
            )
        };

        let first = approve(&text);
        assert_eq!(first.status, 200);
        let body: Value = serde_json::from_slice(&first.body).expect("json");
        assert_eq!(body["ok"], true);
        assert_eq!(body["bytes"], text.len());
        assert_eq!(body["backup"], "");
        assert!(std::path::Path::new(&path).exists());

        let second = approve(&text);
        let body: Value = serde_json::from_slice(&second.body).expect("json");
        assert_eq!(body["backup"], format!("{path}.prev"));

        let invalid = approve("# no block\n");
        assert_eq!(invalid.status, 400);

        let mismatch = app.handle(
            &Request::new("POST", "/api/policy/approve").with_body(
                json!({"domain": "other.com", "text": text})
                    .to_string()
                    .into_bytes(),
            ),
        );
        assert_eq!(mismatch.status, 400);
        assert!(std::fs::read_to_string(&path).expect("read") == text);
    }

    #[test]
    fn export_answers_the_requested_format_and_hides_empty_arrays() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("x1", &options).expect("create");
        store
            .db()
            .execute(
                "INSERT INTO scan_names (scan_id, name, sources_json) VALUES ('x1','a.a.test','[]'), ('x1','b.a.test','[]')",
                [],
            )
            .expect("names");
        // The export marks a URL whose host never answered out of scope (Go's
        // markUnscannedURLs), so the fixture carries the host row a real scan has.
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('x1','a.a.test','alive')",
                [],
            )
            .expect("hosts");
        store
            .db()
            .execute(
                "INSERT INTO scan_urls (scan_id, host, url, kind, method) VALUES
                   ('x1','a.a.test','https://a.a.test/app.js','js',''),
                   ('x1','a.a.test','https://a.a.test/api/users/:id','route','get')",
                [],
            )
            .expect("urls");
        let app = App::new(Some(store));

        let json_export = app.handle(&Request::new("GET", "/api/scans/x1/export?format=json"));
        assert_eq!(json_export.status, 200);
        let body: Value = serde_json::from_slice(&json_export.body).expect("json");
        assert_eq!(body["domain"], "a.test");
        assert_eq!(body["names"].as_array().expect("names").len(), 2);
        assert!(
            body.get("secrets").is_none(),
            "an empty row array is omitted"
        );
        assert!(json_export
            .headers
            .iter()
            .any(|(name, value)| *name == "content-disposition" && value.contains("a.test.json")));

        let names = app.handle(&Request::new("GET", "/api/scans/x1/export?format=names"));
        assert_eq!(names.content_type, "text/plain; charset=utf-8");
        assert_eq!(String::from_utf8_lossy(&names.body), "a.a.test\nb.a.test\n");

        let routes = app.handle(&Request::new(
            "GET",
            "/api/scans/x1/export?format=routes-verified",
        ));
        assert_eq!(
            String::from_utf8_lossy(&routes.body),
            "https://a.a.test/api/users/:id\tGET\t\n"
        );

        let openapi = app.handle(&Request::new("GET", "/api/scans/x1/export?format=openapi"));
        let body: Value = serde_json::from_slice(&openapi.body).expect("json");
        assert_eq!(body["openapi"], "3.0.3");
        assert!(body["paths"]["/api/users/{id}"]["get"].is_object());

        let postman = app.handle(&Request::new("GET", "/api/scans/x1/export?format=postman"));
        let body: Value = serde_json::from_slice(&postman.body).expect("json");
        assert_eq!(body["item"][0]["name"], "a.a.test");

        let bad = app.handle(&Request::new("GET", "/api/scans/x1/export?format=nope"));
        assert_eq!(bad.status, 400);
    }

    #[test]
    fn export_of_an_unknown_scan_is_404() {
        let app = App::new(None);
        assert_eq!(
            app.handle(&Request::new("GET", "/api/scans/missing/export"))
                .status,
            404
        );
    }

    #[test]
    fn a_heartbeat_makes_the_agent_connected_and_visible() {
        let app = App::new(None);
        let before: Value =
            serde_json::from_slice(&app.handle(&Request::new("GET", "/api/agent/state")).body)
                .expect("json");
        assert_eq!(before["connected"], false);

        let response = app.handle(
            &Request::new("POST", "/api/agent/heartbeat").with_body(
                json!({
                    "session_id": "  live-session  ",
                    "policy_loaded": true,
                    "policy_hash": "abc",
                    "scope_in": ["*.a.test"],
                    "manual_only": true,
                    "armed_until": "garbage"
                })
                .to_string()
                .into_bytes(),
            ),
        );
        assert_eq!(response.status, 200);

        let after: Value =
            serde_json::from_slice(&app.handle(&Request::new("GET", "/api/agent/state")).body)
                .expect("json");
        assert_eq!(after["connected"], true);
        assert_eq!(after["session_id"], "live-session");
        assert_eq!(after["policy_loaded"], true);
        assert_eq!(after["scope_in"], json!(["*.a.test"]));
        assert_eq!(
            after["armed_until"], "",
            "an unparsable armed time reads as disarmed"
        );
    }

    #[test]
    fn agent_events_are_validated_stored_and_cleared() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let app = App::new(Some(store));

        let invalid = app.handle(
            &Request::new("POST", "/api/agent/events")
                .with_body(br#"{"kind":"Bad Kind","msg":"x"}"#.to_vec()),
        );
        assert_eq!(invalid.status, 400);
        assert!(String::from_utf8_lossy(&invalid.body).contains("kind must match"));

        let posted = app.handle(
            &Request::new("POST", "/api/agent/events").with_body(
                json!({"session_id": "s1", "kind": "tool_ok", "msg": "done", "data": {"ms": 3}})
                    .to_string()
                    .into_bytes(),
            ),
        );
        assert_eq!(posted.status, 200);
        let body: Value = serde_json::from_slice(&posted.body).expect("json");
        assert!(body["id"].as_i64().expect("id") >= 1);

        let listed: Value =
            serde_json::from_slice(&app.handle(&Request::new("GET", "/api/agent/events")).body)
                .expect("json");
        assert_eq!(listed.as_array().expect("array").len(), 1);
        assert_eq!(listed[0]["kind"], "tool_ok");

        let cleared: Value = serde_json::from_slice(
            &app.handle(&Request::new("DELETE", "/api/agent/events?session_id=s1"))
                .body,
        )
        .expect("json");
        assert_eq!(cleared["deleted"], 1);
    }

    #[test]
    fn the_agent_model_routes_read_and_write_the_selection() {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        let _guard = LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let dir = jsscan_core::testtemp::TestDir::new();
        std::env::set_var("PI_AGENT_DIR", dir.path());
        let app = App::new(None);

        let initial: Value =
            serde_json::from_slice(&app.handle(&Request::new("GET", "/api/agent/model")).body)
                .expect("json");
        assert_eq!(initial["scan_id"], "");

        let set = app.handle(
            &Request::new("POST", "/api/agent/model").with_body(
                json!({
                    "provider": "ollama",
                    "model": "qwen3.5-4b",
                    "api_key": ""
                })
                .to_string()
                .into_bytes(),
            ),
        );
        assert_eq!(set.status, 200);
        let body: Value = serde_json::from_slice(&set.body).expect("json");
        assert_eq!(body["selection"]["provider"], "ollama");
        assert_eq!(body["selection"]["model"], "qwen3.5-4b");
        assert_eq!(body["local"], true);
        assert_eq!(body["restarted"], false);

        let unknown = app.handle(
            &Request::new("POST", "/api/agent/model")
                .with_body(br#"{"provider":"nope","model":"m"}"#.to_vec()),
        );
        assert_eq!(unknown.status, 400);

        std::env::remove_var("PI_AGENT_DIR");
    }

    #[test]
    fn cancel_refuses_a_finished_scan_and_force_stops_a_running_one() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("done1", &options).expect("create");
        store
            .set_status("done1", jsscan_core::model::Status::Done, "")
            .expect("done");
        store.create_scan("busy1", &options).expect("create");
        store
            .set_status("busy1", jsscan_core::model::Status::Crawling, "")
            .expect("crawling");
        let app = App::new(Some(store.clone()));

        let finished = app.handle(&Request::new("POST", "/api/scans/done1/cancel"));
        assert_eq!(finished.status, 409);
        assert!(
            String::from_utf8_lossy(&finished.body).contains("scan is not running (status=done)")
        );

        let busy = app.handle(&Request::new("POST", "/api/scans/busy1/stop"));
        assert_eq!(busy.status, 200);
        assert_eq!(
            jsscan_store::read_scan::load_scan_row(&store, "busy1")
                .expect("read")
                .expect("found")
                .status
                .to_lowercase(),
            "stopped",
            "a row that says it is running with no worker behind it is force-stopped"
        );

        assert_eq!(
            app.handle(&Request::new("POST", "/api/scans/missing/cancel"))
                .status,
            404
        );
    }

    #[test]
    fn resume_and_rescan_queue_a_job_from_the_stored_scan() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("r1", &options).expect("create");
        // A resume is only meaningful for a stopped run; the gate refuses anything
        // else, so the fixture stops the scan the way a stop button would.
        store
            .db()
            .execute("UPDATE scans SET status='stopped' WHERE id='r1'", [])
            .expect("stop");
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('r1','a.test','alive')",
                [],
            )
            .expect("host");

        let queue = std::sync::Arc::new(jsscan_runner::Queue::start(
            store.clone(),
            std::sync::Arc::new(|_url: &str, _headers: &[(String, String)]| {
                Ok(jsscan_crawl::fetch::Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body: b"<html>page</html>".to_vec(),
                    body_hash: "h".to_string(),
                })
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));

        let resume = app.handle(&Request::new("POST", "/api/scans/r1/resume"));
        assert_eq!(resume.status, 202);
        let body: Value = serde_json::from_slice(&resume.body).expect("json");
        assert_eq!(body["status"], "resuming");

        // The worker drains asynchronously; wait for the completion rather than guessing.
        for _ in 0..300 {
            if !queue.completions().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(queue.completions().len(), 1, "the job ran");

        let crawl = app.handle(&Request::new("POST", "/api/scans/r1/crawl"));
        assert_eq!(crawl.status, 202);
        let body: Value = serde_json::from_slice(&crawl.body).expect("json");
        assert_eq!(body["mode"], "unlimited");
    }

    #[test]
    fn a_lifecycle_start_without_a_worker_is_503() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("n1", &options).expect("create");
        let app = App::new(Some(store));
        assert_eq!(
            app.handle(&Request::new("POST", "/api/scans/n1/rescan"))
                .status,
            503
        );
    }

    #[test]
    fn clearing_a_crawl_removes_its_rows_and_returns_a_stopped_scan_to_done() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("c1", &options).expect("create");
        store
            .db()
            .execute_batch(
                "INSERT INTO scan_urls (scan_id, host, url, kind) VALUES ('c1','a.test','https://a.test/x','page');
                 INSERT INTO scan_url_exclusions (scan_id, pattern) VALUES ('c1','https://a.test/private');
                 INSERT INTO scan_secrets (scan_id, type, value) VALUES ('c1','api_key','v');
                 UPDATE scans SET crawl_json='{\"mode\":\"crawl\"}', status='stopped', stopped_stage='crawling' WHERE id='c1';",
            )
            .expect("seed");
        let app = App::new(Some(store.clone()));

        let response = app.handle(&Request::new("DELETE", "/api/scans/c1/crawl"));
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["status"], "done", "a cleared stopped scan is finished");
        assert!(body.get("stopped_stage").is_none());

        for table in ["scan_urls", "scan_url_exclusions", "scan_secrets"] {
            let count: i64 = store
                .read_db()
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .expect("count");
            assert_eq!(count, 0, "{table} must be empty");
        }
        let crawl: String = store
            .read_db()
            .query_row("SELECT crawl_json FROM scans WHERE id='c1'", [], |row| {
                row.get(0)
            })
            .expect("read");
        assert_eq!(crawl, "");

        assert_eq!(
            app.handle(&Request::new("DELETE", "/api/scans/missing/crawl"))
                .status,
            404
        );
    }

    #[test]
    fn render_without_a_browser_says_so_and_records_the_warning() {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        let _guard = LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("r1", &options).expect("create");
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('r1','a.test','alive')",
                [],
            )
            .expect("host");
        let app = App::new(Some(store.clone()));

        std::env::set_var("JSSCAN_BROWSER", "/nonexistent/chrome");
        let response =
            app.handle(&Request::new("POST", "/api/scans/r1/render").with_body(b"{}".to_vec()));
        std::env::remove_var("JSSCAN_BROWSER");

        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["browser"], "missing");
        assert!(body["error"]
            .as_str()
            .expect("error")
            .contains("not a readable file"));

        let shell: Value =
            serde_json::from_slice(&app.handle(&Request::new("GET", "/api/scans/r1")).body)
                .expect("json");
        let warnings = shell["warnings"].as_array().expect("warnings");
        assert!(
            warnings
                .iter()
                .any(|warning| warning.as_str().unwrap_or("").starts_with("render:")),
            "a missing browser is a persisted warning: {warnings:?}"
        );
    }

    #[test]
    fn verifier_skips_rows_it_must_not_ask_and_refuses_auth_without_a_token() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("e1", &options).expect("create");
        store
            .db()
            .execute_batch(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('e1','dead.test','dead');
                 INSERT INTO scan_evidence (scan_id, source, host, kind, path, url, method, fetched_at)
                   VALUES ('e1','openapi','dead.test','path','/api/x','','GET','2024-01-01');
                 INSERT INTO scan_evidence (scan_id, source, host, kind, path, url, method, fetched_at)
                   VALUES ('e1','openapi','dead.test','path','/api/{id}','','GET','2024-01-01');",
            )
            .expect("seed");
        let app = App::new(Some(store.clone()));

        assert!(
            crate::match_route(crate::ROUTES, "/api/scans/e1/evidence/verify").is_some(),
            "the route table must contain the verifier"
        );
        let count: i64 = store
            .read_db()
            .query_row(
                "SELECT COUNT(*) FROM scan_evidence WHERE scan_id='e1'",
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(count, 2, "the seed landed");
        let response = app.handle(
            &Request::new("POST", "/api/scans/e1/evidence/verify").with_body(b"{}".to_vec()),
        );
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");
        assert_eq!(body["checked"], 0);
        assert_eq!(
            body["skipped"], 2,
            "a host the scan does not hold alive is not probed"
        );
        assert_eq!(body["auth_used"], false);

        let refused = app.handle(
            &Request::new("POST", "/api/scans/e1/evidence/verify")
                .with_body(br#"{"use_auth":true}"#.to_vec()),
        );
        assert_eq!(refused.status, 400);
        assert!(String::from_utf8_lossy(&refused.body).contains("no auth_config"));

        assert_eq!(
            app.handle(&Request::new("POST", "/api/scans/nope/evidence/verify"))
                .status,
            404
        );
    }

    #[test]
    fn the_tools_report_names_every_registry_entry_and_reads_reliability_from_scans() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("t1", &options).expect("create");
        store
            .db()
            .execute(
                "UPDATE scans SET enum_json=?1 WHERE id='t1'",
                [r#"{"source_counts":{"certspotter":3,"ct":0},"source_errors":[{"source":"ct","error":"HTTP 502"}]}"#],
            )
            .expect("enum json");
        let app = App::new(Some(store.clone()));

        let response = app.handle(&Request::new("GET", "/api/tools"));
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).expect("json");

        assert_eq!(body["registry"].as_array().expect("registry").len(), 5);
        assert_eq!(body["kali"].as_array().expect("kali").len(), 4);
        assert_eq!(body["nuclei"]["name"], "nuclei");
        assert_eq!(body["passive"].as_array().expect("passive").len(), 6);
        assert_eq!(body["recommended"]["tools"][0], "subfinder-json");

        let reliability = &body["reliability"];
        assert_eq!(reliability["certspotter"]["runs"], 1);
        assert_eq!(reliability["certspotter"]["failed"], 0);
        assert_eq!(
            reliability["ct"]["runs"], 1,
            "a source that errored still ran"
        );
        assert_eq!(reliability["ct"]["failed"], 1);
    }

    #[test]
    fn a_net_run_is_listed_read_and_deleted_through_the_module_prefix() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let mut run = jsscan_store::netvapt::NetRun::queued(
            "run1",
            "192.168.1.0/24",
            "eth0",
            false,
            "netprobe",
            "probe",
        );
        run.created_at = "2026-10-29T12:00:00.123456789Z".into();
        store.create_net_run(&run).expect("create");
        store
            .set_net_run_status("run1", "done", "")
            .expect("status");
        store
            .set_net_run_counts("run1", 1, 12, 480)
            .expect("counts");
        store
            .add_net_host(&jsscan_store::netvapt::NetHost {
                run_id: "run1".into(),
                ip: "192.168.1.10".into(),
                mac: "aa:bb:cc:dd:ee:ff".into(),
                hostnames: "printer.lan".into(),
                os_hint: "linux".into(),
                ttl: 64,
                sources: "arp,dns".into(),
                ..Default::default()
            })
            .expect("host");
        store
            .add_net_port(&jsscan_store::netvapt::NetPort {
                run_id: "run1".into(),
                ip: "192.168.1.10".into(),
                port: 443,
                state: "open".into(),
                ..Default::default()
            })
            .expect("port");
        let app = App::new(Some(store.clone()));

        let list: Value =
            serde_json::from_slice(&app.handle(&Request::new("GET", "/api/m/netvapt/runs")).body)
                .expect("json");
        assert_eq!(list["total"], 1);
        assert_eq!(list["runs"][0]["created_at"], "2026-10-29T12:00:00Z");
        assert_eq!(list["runs"][0]["host_count"], 1);

        let one: Value = serde_json::from_slice(
            &app.handle(&Request::new("GET", "/api/m/netvapt/runs/run1"))
                .body,
        )
        .expect("json");
        assert_eq!(one["ports"], 1);
        assert_eq!(one["hosts"][0]["hostnames"][0], "printer.lan");
        assert_eq!(one["hosts"][0]["sources"][1], "dns");
        assert_eq!(one["hosts"][0]["ports"][0]["port"], 443);
        assert!(one["hosts"][0]["ports"][0]["state"].is_string());

        assert_eq!(
            app.handle(&Request::new("GET", "/api/m/netvapt/runs/missing"))
                .status,
            404
        );

        let deleted = app.handle(&Request::new("DELETE", "/api/m/netvapt/runs/run1"));
        assert_eq!(deleted.status, 200);
        assert!(store.get_net_run("run1").expect("read").is_none());
        assert_eq!(
            app.handle(&Request::new("DELETE", "/api/m/netvapt/runs/run1"))
                .status,
            404
        );
    }

    #[test]
    fn the_lan_start_refuses_what_the_helper_would_only_refuse_after_a_spawn() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let app = App::new(Some(store.clone()));

        let empty = app.handle(&Request::new("POST", "/api/m/netvapt/runs"));
        assert_eq!(empty.status, 400);
        assert!(String::from_utf8_lossy(&empty.body).contains("invalid JSON body"));

        let no_iface = app.handle(
            &Request::new("POST", "/api/m/netvapt/runs")
                .with_body(br#"{"cidr":"192.168.1.0/24"}"#.to_vec()),
        );
        assert_eq!(no_iface.status, 400);
        assert!(String::from_utf8_lossy(&no_iface.body).contains("iface is required"));

        let public = app.handle(
            &Request::new("POST", "/api/m/netvapt/runs")
                .with_body(br#"{"iface":"eth0","cidr":"8.8.8.0/24"}"#.to_vec()),
        );
        assert_eq!(public.status, 400);
        assert!(
            String::from_utf8_lossy(&public.body).contains("private"),
            "a public network is refused by the scope rule, not probed"
        );

        // A missing helper must be named as such. It used to read as an empty
        // interface list, so the operator saw "no interface named" and went
        // looking for the wrong thing.
        std::env::set_var("JSSCAN_NETPROBE", "/nonexistent/netprobe-for-test");
        let unknown = app.handle(&Request::new("POST", "/api/m/netvapt/runs").with_body(
            br#"{"iface":"definitely-not-an-interface","cidr":"192.168.1.0/24"}"#.to_vec(),
        ));
        std::env::remove_var("JSSCAN_NETPROBE");
        assert_eq!(unknown.status, 400);
        let body = String::from_utf8_lossy(&unknown.body);
        assert!(
            body.contains("netprobe helper not found"),
            "the refusal names the helper, not a missing interface: {body}"
        );

        // Nothing above reached the helper, so no row was created.
        assert!(store.list_net_runs(10).expect("list").is_empty());
    }

    #[test]
    fn evidence_collect_refuses_unknown_sources_and_records_an_empty_attempt() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("ev1", &options).expect("create");
        let app = App::new(Some(store.clone()));

        let unknown = app.handle(
            &Request::new("POST", "/api/scans/ev1/evidence/collect")
                .with_body(br#"{"sources":["ct"]}"#.to_vec()),
        );
        assert_eq!(unknown.status, 400);
        assert!(String::from_utf8_lossy(&unknown.body).contains("unknown evidence source"));

        // Wayback is not a host source; with no responding hosts there is nothing to ask.
        let nothing = app.handle(
            &Request::new("POST", "/api/scans/ev1/evidence/collect")
                .with_body(br#"{"sources":["wayback"]}"#.to_vec()),
        );
        assert_eq!(nothing.status, 400);
        assert!(String::from_utf8_lossy(&nothing.body).contains("no responding in-scope hosts"));

        let runs = jsscan_store::evidence_runs(&store, "ev1").expect("runs");
        assert_eq!(runs.len(), 1, "the attempt is recorded");
        assert_eq!(runs[0].rows_found, 0);

        assert_eq!(
            app.handle(
                &Request::new("POST", "/api/scans/nope/evidence/collect").with_body(b"{}".to_vec())
            )
            .status,
            404
        );
    }
}
