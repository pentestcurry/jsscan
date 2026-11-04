use super::*;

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
