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

mod routes_agent;
/// The server's state.
mod routes_scans;
mod routes_vdp;
mod routes_verify;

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
    /// The direct-Ollama agent runtime (the Pi replacement). Present on the
    /// production server; absent in routing-only tests.
    agent_runtime: Option<std::sync::Arc<crate::agent_loop::AgentRuntime>>,
    /// The last `/api/tools` payload and when it was built.
    tools_cache: std::sync::Mutex<Option<(std::time::Instant, Value)>>,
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
            agent_runtime: None,
            tools_cache: std::sync::Mutex::new(None),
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
            agent_runtime: None,
            tools_cache: std::sync::Mutex::new(None),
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

    /// Attach the direct-Ollama agent runtime (chat, policy load/arm).
    pub fn with_agent_runtime(
        mut self,
        runtime: std::sync::Arc<crate::agent_loop::AgentRuntime>,
    ) -> Self {
        self.agent_runtime = Some(runtime);
        self
    }

    pub fn agent_runtime(
        &self,
    ) -> Option<std::sync::Arc<crate::agent_loop::AgentRuntime>> {
        self.agent_runtime.clone()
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
        vdp_session_fetch()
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
            return ui::asset(asset_path, &request.headers);
        }

        let Some((route, params, methods)) = match_route(ROUTES, &request.path) else {
            return Response::text(404, "404 page not found\n");
        };
        if !methods.iter().any(|allowed| *allowed == method) {
            return method_not_allowed(methods);
        }

        match route {
            "/" | "/scan/{}" | "/history" => ui::index(),
            "/api/health" => {
                // `status` stays exactly "ok" (Go parity, and the desktop
                // launcher's probe). The store fields make a degraded
                // deployment visible: no reader pool means every read queues
                // behind the writer.
                let mut body = json!({ "status": "ok" });
                if let Some(store) = &self.store {
                    body["reader_pool"] = json!(store.has_reader_pool());
                    body["journal_mode"] = json!(store.journal_mode());
                    body["store_redirected"] = json!(store.final_path().is_some());
                }
                Response::json(200, body)
            }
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
            "/api/m/netvapt/engagements/{}/scope" => {
                if method == "POST" {
                    crate::vapt_assistant::set_scope(self.store.as_ref(), &params[0], request)
                } else {
                    Response::json(405, json!({ "error": "method not allowed" }))
                }
            }
            "/api/m/netvapt/engagements/{}/audit" => {
                crate::vapt_assistant::audit(self.store.as_ref(), &params[0])
            }
            "/api/m/netvapt/engagements/{}/audit.csv" => {
                crate::vapt_assistant::audit_csv(self.store.as_ref(), &params[0])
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
            "/api/tools" => self.tools(request),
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
            "/api/scans/{}/secrets" => self.secrets(request, &params[0]),
            "/api/scans/{}/hosts" => self.hosts(request, &params[0]),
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
            "/api/scans/{}/replay" => match &self.store {
                Some(store) => {
                    let body: serde_json::Value =
                        serde_json::from_slice(&request.body).unwrap_or(serde_json::Value::Null);
                    let outcome = crate::replay::run(store, &params[0], &body);
                    Response::json(outcome.status, outcome.body)
                }
                None => scan_not_found(),
            },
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
            "/api/scans/{}/judge-secrets" => self.judge_secrets(request, &params[0]),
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
            "/api/agent/chat" => self.agent_chat(request),
            "/api/agent/policy" => {
                if method == "POST" {
                    self.agent_policy_load(request)
                } else {
                    self.agent_policy_status()
                }
            }
            "/api/agent/arm" => self.agent_arm(request),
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

    /// `GET /api/tools`, reusing the last answer for [`crate::tools::CACHE_TTL`].
    /// `?refresh=1` is the explicit re-probe.
    fn tools(&self, request: &Request) -> Response {
        let refresh = query_text(request, "refresh").as_deref() == Some("1");
        let mut cache = match self.tools_cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !refresh {
            if let Some((at, payload)) = cache.as_ref() {
                if at.elapsed() < crate::tools::CACHE_TTL {
                    return Response::json(200, payload.clone());
                }
            }
        }
        let response = crate::tools::handler(self.store.as_ref());
        let payload = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        *cache = Some((std::time::Instant::now(), payload));
        response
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

/// The VDP discovery fetch: the evidence stage's session rules in one place,
/// shared by the HTTP handler and the agent loop's `jsscan_vdp` tool.
pub(crate) fn vdp_session_fetch() -> impl jsscan_vdp::live::Fetch {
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

/// `NormalizeDomain`: lowercase, strip scheme, path, port and a trailing dot.
pub(crate) fn normalize_domain(text: &str) -> String {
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
/// would collide, which is why the counter is nudged on each call. The agent
/// loop's scan start draws from the same sequencer so ids never collide.
pub(crate) fn next_id() -> u128 {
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
    fn replay_without_a_store_answers_not_found_instead_of_panicking() {
        let app = App::new(None);
        let request = Request::new("POST", "/api/scans/scan-1/replay").with_body(b"{}".to_vec());
        let response = app.handle(&request);
        assert_eq!(response.status, 404);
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
    fn an_omitted_live_key_defaults_to_true() {
        let path =
            std::env::temp_dir().join(format!("jsscan-livedefault-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let app = App::new(Some(store.clone()));

        for (body, want) in [
            (br#"{"domain":"a.test"}"#.to_vec(), true),
            (br#"{"domain":"a.test","live":false}"#.to_vec(), false),
        ] {
            let request = Request::new("POST", "/api/scans").with_body(body);
            let response = app.handle(&request);
            assert_eq!(
                response.status,
                202,
                "{}",
                String::from_utf8_lossy(&response.body)
            );
            let payload: serde_json::Value = serde_json::from_slice(&response.body).expect("json");
            let id = payload["id"].as_str().expect("id");
            let scan = jsscan_store::read_scan::load_scan_row(&store, id)
                .expect("row")
                .expect("scan");
            assert_eq!(
                scan.options.live,
                want,
                "live default for body {:?}",
                payload.to_string()
            );
        }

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

        // An explicit tool list keeps this test off the network: a bare POST now
        // defaults to the recommended enumerators (real binaries), which is the
        // production behaviour — but this test's point is create → run → stored,
        // with enumeration of nothing. An unknown tool name runs nothing.
        let request = Request::new("POST", "/api/scans")
            .with_body(br#"{"domain":"a.test","tools":["__absent_tool__"]}"#.to_vec());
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

        // A restart used to leave the row as error while telling the operator
        // to press Resume. That row must queue; a real failure must not.
        store.create_scan("r-interrupt", &options).expect("create");
        store
            .db()
            .execute(
                "UPDATE scans SET status='error', error='interrupted by server restart; use Resume to continue' WHERE id='r-interrupt'",
                [],
            )
            .expect("stamp");
        let again = app.handle(&Request::new("POST", "/api/scans/r-interrupt/resume"));
        assert_eq!(
            again.status,
            202,
            "{}",
            String::from_utf8_lossy(&again.body)
        );

        store.create_scan("r-failed", &options).expect("create");
        store
            .db()
            .execute(
                "UPDATE scans SET status='error', error='dns timeout' WHERE id='r-failed'",
                [],
            )
            .expect("stamp");
        let refused = app.handle(&Request::new("POST", "/api/scans/r-failed/resume"));
        assert_eq!(refused.status, 409);
        let body: Value = serde_json::from_slice(&crawl.body).expect("json");
        assert_eq!(body["mode"], "unlimited");
    }

    #[test]
    fn stall_pages_defaults_to_10_when_zero() {
        // Stored options keep the user's 0 ("never stall"); the job the route
        // queues must carry the pipeline default so a crawl cannot loop forever.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('s1','a.test','alive')",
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
                        headers: vec![],
                    },
                    body: Vec::new(),
                    body_hash: "h".to_string(),
                })
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));

        let crawl = app.handle(&Request::new("POST", "/api/scans/s1/crawl"));
        assert_eq!(
            crawl.status,
            202,
            "{}",
            String::from_utf8_lossy(&crawl.body)
        );

        let jobs = queue.submitted();
        let job = jobs
            .iter()
            .find(|job| job.scan_id == "s1")
            .expect("crawl job queued");
        assert_eq!(
            job.options.stall_pages,
            jsscan_core::model::DEFAULT_STALL_PAGES
        );
        // The stored row keeps 0 — the default is a pipeline value, not an edit.
        let stored = jsscan_store::read_scan::load_scan_row(&store, "s1")
            .expect("read")
            .expect("row");
        assert_eq!(stored.options.stall_pages, 0);
    }

    #[test]
    fn seeds_exclude_out_of_zone_hosts() {
        // Alive hosts outside the scanned domain must never become crawl seeds,
        // whatever enumeration source produced them.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "example.com"})).expect("options");
        store.create_scan("z1", &options).expect("create");
        for host in ["api.example.com", "example.com", "api.other.com"] {
            store
                .db()
                .execute(
                    &format!(
                        "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('z1','{host}','alive')"
                    ),
                    [],
                )
                .expect("host");
        }

        let queue = std::sync::Arc::new(jsscan_runner::Queue::start(
            store.clone(),
            std::sync::Arc::new(|_url: &str, _headers: &[(String, String)]| {
                Ok(jsscan_crawl::fetch::Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![],
                    },
                    body: Vec::new(),
                    body_hash: "h".to_string(),
                })
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));

        let crawl = app.handle(&Request::new("POST", "/api/scans/z1/crawl"));
        assert_eq!(
            crawl.status,
            202,
            "{}",
            String::from_utf8_lossy(&crawl.body)
        );

        let jobs = queue.submitted();
        let job = jobs
            .iter()
            .find(|job| job.scan_id == "z1")
            .expect("crawl job queued");
        let mut seeds = job.seeds.clone();
        seeds.sort();
        assert_eq!(
            seeds,
            vec![
                "https://api.example.com/".to_string(),
                "https://example.com/".to_string()
            ]
        );
    }

    #[test]
    fn resume_marks_the_scan_queued_so_the_button_shows_work() {
        // The single-worker queue can hold a resume behind another scan for a long
        // time. Leaving the row `stopped` made Resume look like a dead button: the
        // page kept saying stopped and nothing advanced. A queued resume must say so.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({ "domain": "example.com" })).expect("options");
        store.create_scan("rq1", &options).expect("create");
        store
            .db()
            .execute(
                "UPDATE scans SET status='stopped', stopped_stage='crawling' WHERE id='rq1'",
                [],
            )
            .expect("stop");
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('rq1','example.com','alive')",
                [],
            )
            .expect("host");

        // Hold the single worker on another scan so rq1's resume is genuinely
        // waiting its turn — the exact situation a dead-looking Resume came from.
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let blocked = std::sync::Mutex::new(blocked);
        let queue = std::sync::Arc::new(jsscan_runner::Queue::start(
            store.clone(),
            std::sync::Arc::new(move |_url: &str, _headers: &[(String, String)]| {
                if let Ok(blocked) = blocked.lock() {
                    let _ = blocked.recv();
                }
                Err(std::io::Error::other("no network in test"))
            }),
        ));
        let busy_options: jsscan_core::model::Options =
            serde_json::from_value(json!({ "domain": "busy.example" })).expect("options");
        store.create_scan("busy", &busy_options).expect("create busy");
        assert!(queue.submit(jsscan_runner::Job {
            scan_id: "busy".to_string(),
            options: jsscan_runner::ScanOptions {
                domain: "busy.example".to_string(),
                ..Default::default()
            },
            seeds: vec!["https://busy.example/".to_string()],
        }));
        for _ in 0..200 {
            if queue.is_running("busy") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(queue.is_running("busy"), "the blocking job must hold the worker");

        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));
        let resume = app.handle(&Request::new("POST", "/api/scans/rq1/resume"));
        assert_eq!(resume.status, 202);
        let status: String = store
            .db()
            .query_row("SELECT status FROM scans WHERE id='rq1'", [], |row| row.get(0))
            .expect("status");
        assert_eq!(
            status, "queued",
            "a resume waiting behind another scan must read as queued, not stopped"
        );
        drop(release);
        drop(app);
        drop(queue);
    }

    #[test]
    fn subdomain_target_skips_enumeration_even_when_the_ui_sends_sources() {
        // The dashboard sends every source/tool and printed "subdomain detected —
        // discovery skipped", but the Rust create path only printed the hint. A
        // subdomain target must clear the lists so the pipeline seeds the host.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let queue = std::sync::Arc::new(jsscan_runner::Queue::start(
            store.clone(),
            std::sync::Arc::new(|_url: &str, _headers: &[(String, String)]| {
                Err(std::io::Error::other("no network in test"))
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));
        let body = json!({
            "domain": "uat-app.example.co.in",
            "sources": ["ct", "certspotter"],
            "tools": ["subfinder-json"],
        })
        .to_string();
        let created = app.handle(&Request::new("POST", "/api/scans").with_body(body.into_bytes()));
        assert_eq!(created.status, 202, "{}", String::from_utf8_lossy(&created.body));
        let jobs = queue.submitted();
        let job = jobs.last().expect("scan queued");
        assert!(
            !job.options.enumerate,
            "a subdomain target must not enumerate"
        );
        assert_eq!(job.seeds, vec!["https://uat-app.example.co.in/".to_string()]);
    }

    #[test]
    fn apex_target_still_enumerates() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let queue = std::sync::Arc::new(jsscan_runner::Queue::start(
            store.clone(),
            std::sync::Arc::new(|_url: &str, _headers: &[(String, String)]| {
                Err(std::io::Error::other("no network in test"))
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));
        let body = json!({
            "domain": "example.co.in",
            "sources": ["ct"],
        })
        .to_string();
        let created = app.handle(&Request::new("POST", "/api/scans").with_body(body.into_bytes()));
        assert_eq!(created.status, 202);
        let jobs = queue.submitted();
        let job = jobs.last().expect("scan queued");
        assert!(job.options.enumerate, "an apex target must still enumerate");
    }

    #[test]
    fn resume_from_crawl_skips_enum_and_live_probe() {
        // Go's Resume dispatches on the stopped stage: a crawl stop seeds from
        // the stored alive hosts and goes straight to the crawl. Re-enumerating
        // and re-probing 300 hosts every Resume burns minutes for no gain.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options = serde_json::from_value(json!({
            "domain": "example.com",
            "sources": ["crtsh"]
        }))
        .expect("options");
        store.create_scan("rc1", &options).expect("create");
        store
            .db()
            .execute(
                "UPDATE scans SET status='stopped', stopped_stage='crawling' WHERE id='rc1'",
                [],
            )
            .expect("stop");
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('rc1','api.example.com','alive')",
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
                        headers: vec![],
                    },
                    body: Vec::new(),
                    body_hash: "h".to_string(),
                })
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));

        let resume = app.handle(&Request::new("POST", "/api/scans/rc1/resume"));
        assert_eq!(
            resume.status,
            202,
            "{}",
            String::from_utf8_lossy(&resume.body)
        );

        let jobs = queue.submitted();
        let job = jobs
            .iter()
            .find(|job| job.scan_id == "rc1")
            .expect("resume job queued");
        assert!(
            job.options.skip_live,
            "crawl resume must skip the live probe"
        );
        assert!(!job.options.enumerate, "crawl resume must not re-enumerate");
        assert_eq!(job.seeds, vec!["https://api.example.com/".to_string()]);
    }

    #[test]
    fn resume_from_probing_finishes_probe_then_crawls() {
        // Go's resumeLive: a probe stop re-checks only the names the earlier
        // pass never answered, keeps the rows it did answer, then continues to
        // the crawl — never a surprise re-enumeration.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options = serde_json::from_value(json!({
            "domain": "example.com",
            "sources": ["crtsh"]
        }))
        .expect("options");
        store.create_scan("rp1", &options).expect("create");
        store
            .db()
            .execute(
                "UPDATE scans SET status='stopped', stopped_stage='probing' WHERE id='rp1'",
                [],
            )
            .expect("stop");
        // One host the earlier pass answered, one it never reached.
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('rp1','api.example.com','alive'),('rp1','pending.example.com','not_checked')",
                [],
            )
            .expect("hosts");

        let queue = std::sync::Arc::new(jsscan_runner::Queue::start(
            store.clone(),
            std::sync::Arc::new(|_url: &str, _headers: &[(String, String)]| {
                Ok(jsscan_crawl::fetch::Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![],
                    },
                    body: Vec::new(),
                    body_hash: "h".to_string(),
                })
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));

        let resume = app.handle(&Request::new("POST", "/api/scans/rp1/resume"));
        assert_eq!(
            resume.status,
            202,
            "{}",
            String::from_utf8_lossy(&resume.body)
        );

        let jobs = queue.submitted();
        let job = jobs
            .iter()
            .find(|job| job.scan_id == "rp1")
            .expect("resume job queued");
        assert!(
            !job.options.enumerate,
            "probing resume must not re-enumerate"
        );
        assert!(
            job.options.probe_resume,
            "probing resume must merge kept host rows"
        );
        assert!(
            !job.options.skip_live,
            "probing resume must still run the live stage"
        );
        // Only the pending name seeds the probe — the answered host is kept,
        // not re-fetched.
        assert_eq!(job.seeds, vec!["https://pending.example.com/".to_string()]);
    }

    #[test]
    fn crawl_verify_secrets_toggle_is_persisted_before_the_job_is_queued() {
        // The verify stage reads its flag back from the stored row, so the
        // route must persist verify_secrets before queueing — a toggle that
        // only lived in the request would be silently ignored.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("v1", &options).expect("create");
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('v1','a.test','alive')",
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
                    // No secrets: the verify gate runs but has nothing to dial.
                    body: b"<html><body>plain page</body></html>".to_vec(),
                    body_hash: "h".to_string(),
                })
            }),
        ));
        let app = App::with_queue(store.clone(), std::sync::Arc::clone(&queue));

        let request = Request::new("POST", "/api/scans/v1/crawl")
            .with_body(br#"{"verify_secrets":true}"#.to_vec());
        let response = app.handle(&request);
        assert_eq!(
            response.status,
            202,
            "{}",
            String::from_utf8_lossy(&response.body)
        );

        // The flag must already be on the stored row — that is the value the
        // runner's verify_if_requested re-reads after the crawl flushes.
        let scan = jsscan_store::read_scan::load_scan_row(&store, "v1")
            .expect("load")
            .expect("scan");
        assert!(
            scan.options.verify_secrets,
            "verify_secrets was not persisted by the crawl route"
        );

        for _ in 0..300 {
            if !queue.completions().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(queue.completions().len(), 1, "the crawl job ran");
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
    fn the_tools_report_is_cached_until_refreshed() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("t1", &options).expect("create");
        store
            .db()
            .execute(
                "UPDATE scans SET enum_json=?1 WHERE id='t1'",
                [r#"{"source_counts":{"certspotter":3}}"#],
            )
            .expect("enum json");
        let app = App::new(Some(store.clone()));

        let first = app.handle(&Request::new("GET", "/api/tools"));
        assert_eq!(first.status, 200);

        // A store change behind the cache is invisible on the next read...
        store
            .db()
            .execute(
                "UPDATE scans SET enum_json=?1 WHERE id='t1'",
                [r#"{"source_counts":{"ct":9}}"#],
            )
            .expect("enum json");
        let cached = app.handle(&Request::new("GET", "/api/tools"));
        assert_eq!(cached.body, first.body, "the second read is the cached answer");

        // ...until the caller asks for a refresh.
        let refreshed = app.handle(&Request::new("GET", "/api/tools?refresh=1"));
        assert_ne!(refreshed.body, first.body);
        let body: Value = serde_json::from_slice(&refreshed.body).expect("json");
        assert_eq!(body["reliability"]["ct"]["runs"], 1);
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
    #[test]
    fn secrets_signal_export_matches_the_rollup() {
        // The export's signal filter is the rollup's signal_values predicate:
        // typed, non-info, non-demoted. If they drift, the dashboard's "worth a
        // look" count and the exported file disagree.
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "example.com"})).expect("options");
        store.create_scan("sig1", &options).expect("create");
        store
            .db()
            .execute(
                "INSERT INTO scan_secrets
                 (scan_id, type, value, source_url, severity, description, policy_status, occurrences)
                 VALUES
                 ('sig1','openai_api_key','sk-proj-signal001','https://a.test/app.js','critical','openai','UNCLASSIFIED',1),
                 ('sig1','high_entropy_string','Qw3rTy9Pz2Lm5Nv8XkR7sJ4','https://a.test/app.js','low','noise','UNCLASSIFIED',1),
                 ('sig1','credential_context_string','ctxguess0123456789abcdef','https://a.test/app.js','medium','ctx','UNCLASSIFIED',1),
                 ('sig1','google_api_key','AIzaInfoOnly0000000000000000000','https://a.test/app.js','info','google','UNCLASSIFIED',1),
                 ('sig1','stripe_publishable_key','pk_live_demoted000000000000','https://a.test/app.js','low','stripe','DEMOTED_PUBLIC',1),
                 ('sig1','aws_access_key_id','AKIAINVALIDCHECKSUM000','https://a.test/app.js','high','aws','INVALID_CHECKSUM',1)",
                [],
            )
            .expect("secrets");
        let app = App::new(Some(store.clone()));

        let rollup = jsscan_store::read_secrets::secret_rollup(&store, "sig1").expect("rollup");
        assert_eq!(
            rollup.signal_values, 1,
            "only the typed critical row is signal"
        );

        let res = app.handle(&Request::new(
            "GET",
            "/api/scans/sig1/export?format=secrets-signal",
        ));
        assert_eq!(res.status, 200);
        let body = String::from_utf8_lossy(&res.body);
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(
            lines.len(),
            1 + rollup.signal_values as usize,
            "header + signal rows only:
{body}"
        );
        assert!(lines[1].contains("sk-proj-signal001"), "{body}");
    }
}
