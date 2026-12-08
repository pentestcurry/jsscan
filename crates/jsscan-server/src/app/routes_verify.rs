use super::*;

impl App {
    /// `POST /api/scans/{id}/verify-secrets` — the on-demand pass.
    ///
    /// Runs the same bounded, read-only probe set the runner uses, regardless of the
    /// stored `verify_secrets` switch: the button means "check now", the switch means
    /// "check after every crawl". A verification failure is a 500, because the caller
    /// asked for verdicts and none were written.
    pub(super) fn verify_secrets(&self, request: &Request, id: &str) -> Response {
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

    /// `POST /api/scans/{id}/judge-secrets` — the on-demand LLM judge pass.
    ///
    /// Judges the residue the deterministic rules did not settle (undemoted
    /// entropy strings, labelled credentials) with a local model. Verdicts
    /// are proposals stored on the rows (`judge_verdict`/`judge_reason`);
    /// `verified` is never touched — only the active verifier confirms.
    /// Body may carry `{"model": "..."}`; the stored selection or the
    /// bench-chosen default applies otherwise. An unreachable Ollama is a
    /// 502 (nothing was written), distinct from a scan with no residue.
    pub(super) fn judge_secrets(&self, request: &Request, id: &str) -> Response {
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

        let model = self
            .requested_judge_model(request)
            .unwrap_or_else(|| jsscan_runner::judge::DEFAULT_JUDGE_MODEL.to_string());
        let host = match crate::agent_loop::find_ollama_host() {
            Ok(host) => host,
            Err(error) => {
                return Response::json(
                    502,
                    json!({ "error": format!("ollama not reachable: {error}") }),
                )
            }
        };
        let (judged, credential, publishable, noise) =
            match jsscan_runner::judge::judge_scan_secrets(store, id, &model, &host) {
                Ok(counts) => counts,
                Err(error) => {
                    return Response::json(
                        502,
                        json!({ "error": format!("judge pass failed: {error}") }),
                    )
                }
            };

        let scan = match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => scan,
            Ok(None) => return Response::json(500, json!({ "error": "scan vanished during judging" })),
            Err(error) => return internal(error),
        };
        match serde_json::to_value(&scan) {
            Ok(scan) => Response::json(
                200,
                json!({
                    "scan": scan,
                    "model": model,
                    "judged": judged,
                    "credential": credential,
                    "publishable": publishable,
                    "noise": noise,
                }),
            ),
            Err(error) => internal(error),
        }
    }

    /// The judge model named in the request body, if any. A malformed body
    /// is not an error — the default applies (the button sends none).
    fn requested_judge_model(&self, request: &Request) -> Option<String> {
        let body: serde_json::Value = serde_json::from_slice(&request.body).ok()?;
        let model = body.get("model")?.as_str()?.trim();
        if model.is_empty() {
            None
        } else {
            Some(model.to_string())
        }
    }
}
