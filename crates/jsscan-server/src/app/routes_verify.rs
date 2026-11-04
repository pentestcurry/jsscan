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
}
