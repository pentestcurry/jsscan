use super::*;

/// The stored model selection's model id (empty when none is stored).
fn stored_model() -> String {
    match jsscan_pimodel::dir() {
        Ok(dir) => jsscan_pimodel::current(&dir)
            .map(|selection| selection.model)
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

impl App {
    /// `GET /api/agent/state` — the supervision snapshot, clock-derived.
    pub(super) fn agent_snapshot(&self) -> Response {
        let state = self
            .agent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Response::json(200, state.snapshot(std::time::Instant::now()))
    }

    /// `POST /api/agent/heartbeat` — the extension's ten-second report.
    pub(super) fn agent_heartbeat(&self, request: &Request) -> Response {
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
    pub(super) fn agent_model_get(&self, request: &Request) -> Response {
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
    pub(super) fn agent_model_set(&self, request: &Request) -> Response {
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
        // The direct-Ollama loop reads the selection per turn, so a switch
        // needs no session restart. A legacy Pi supervisor, when attached,
        // still restarts its session on the new model.
        let restarted = match self
            .pi
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            Some(pi) => pi.restart_with_model(model),
            None => false,
        };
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
                "restarted": restarted,
                "message": message,
                "local": local,
            }),
        )
    }

    /// `POST /api/agent/events` — one activity record, validated then bounded.
    pub(super) fn agent_event_post(&self, request: &Request) -> Response {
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
    pub(super) fn agent_events_clear(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(200, json!({ "deleted": 0 }));
        };
        let session_id = query_text(request, "session_id").unwrap_or_default();
        match store.clear_agent_events(session_id.trim()) {
            Ok(deleted) => Response::json(200, json!({ "deleted": deleted })),
            Err(error) => internal(error),
        }
    }

    /// `POST /api/agent/chat` — one agent turn. The loop runs on a worker
    /// thread (a local model can take minutes cold); this handler waits for
    /// its verdict. Body: `{message, model?}`. The model defaults to the
    /// stored selection.
    pub(super) fn agent_chat(&self, request: &Request) -> Response {
        let Some(runtime) = self.agent_runtime.clone() else {
            return Response::json(503, json!({ "error": "agent runtime not configured" }));
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let message = body["message"].as_str().unwrap_or("").trim().to_string();
        if message.is_empty() {
            return Response::json(400, json!({ "error": "message is required" }));
        }
        let model = body["model"]
            .as_str()
            .map(str::trim)
            .filter(|model| !model.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| stored_model());
        if model.is_empty() {
            return Response::json(
                400,
                json!({ "error": "no model selected — pick one in the Model card, or pass model in the body" }),
            );
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new().name("agent-chat".to_string());
        let spawned = worker.spawn(move || {
            let _ = tx.send(runtime.chat(&message, &model));
        });
        if let Err(error) = spawned {
            return Response::json(500, json!({ "error": format!("cannot start agent thread: {error}") }));
        }
        match rx.recv() {
            Ok(Ok(text)) => Response::json(200, json!({ "reply": text })),
            Ok(Err(error)) => Response::json(502, json!({ "error": error })),
            Err(_) => Response::json(500, json!({ "error": "agent thread died without answering" })),
        }
    }

    /// `POST /api/agent/policy` — load (or reload) the policy file. The
    /// operator's gate-open moment, replacing `/jsscan-policy`.
    pub(super) fn agent_policy_load(&self, _request: &Request) -> Response {
        let Some(runtime) = self.agent_runtime.clone() else {
            return Response::json(503, json!({ "error": "agent runtime not configured" }));
        };
        match runtime.load_policy() {
            Ok(summary) => {
                runtime.report(
                    "policy",
                    &format!("policy loaded: {} (hash {})", runtime.loaded_domain(), runtime.loaded_hash()),
                    Some(json!({"domain": runtime.loaded_domain(), "hash": runtime.loaded_hash()})),
                );
                Response::json(200, json!({ "ok": true, "summary": summary }))
            }
            Err(error) => {
                runtime.report("policy_err", &format!("policy load FAILED: {error}"), None);
                Response::json(400, json!({ "error": error }))
            }
        }
    }

    /// `GET /api/agent/policy` — the loaded policy's state plus the API
    /// health line `/jsscan-status` used to print.
    pub(super) fn agent_policy_status(&self) -> Response {
        let Some(runtime) = self.agent_runtime.clone() else {
            return Response::json(503, json!({ "error": "agent runtime not configured" }));
        };
        let loaded = runtime.loaded_snapshot();
        Response::json(
            200,
            json!({
                "loaded": loaded.is_some(),
                "hash": loaded.as_ref().map(|(hash, _)| hash.clone()).unwrap_or_default(),
                "domain": loaded.as_ref().map(|(_, domain)| domain.clone()).unwrap_or_default(),
                "api": "loopback (in-process)",
                "ollama": crate::agent_loop::find_ollama_host().ok(),
            }),
        )
    }

    /// `POST /api/agent/arm` — arm (or disarm with 0) the scan-start window.
    /// Operator-only: reachable from the loopback dashboard, never from the
    /// model (no tool exposes it).
    pub(super) fn agent_arm(&self, request: &Request) -> Response {
        let Some(runtime) = self.agent_runtime.clone() else {
            return Response::json(503, json!({ "error": "agent runtime not configured" }));
        };
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let minutes = body["minutes"].as_i64().unwrap_or(0);
        match runtime.arm(minutes) {
            Ok(summary) => {
                runtime.report("arm", &summary.lines().next().unwrap_or(&summary), None);
                Response::json(200, json!({ "ok": true, "summary": summary }))
            }
            Err(error) => {
                runtime.report("arm", &format!("arming refused — {error}"), None);
                Response::json(400, json!({ "error": error }))
            }
        }
    }

    /// `GET /api/agent/events` — the bounded log, oldest first.
    pub(super) fn agent_events(&self, request: &Request) -> Response {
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
}
