use super::*;

impl App {
    /// `GET /api/vdp` — domains with a stored authorisation record.
    pub(super) fn vdp_list(&self) -> Response {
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
    pub(super) fn vdp_get(&self, request: &Request, domain: &str) -> Response {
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
}
