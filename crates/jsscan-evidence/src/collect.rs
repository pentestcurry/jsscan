//! Probing for a spec, and turning what answers into rows.
//!
//! The probe list is a convention list, and conventions are guesses: `/openapi.json` is
//! where most frameworks put it, `/swagger.json` is where older ones did, `/api-docs`
//! and `/v3/api-docs` cover springdoc and swagger-ui. A probe that returns HTML is not a
//! failure — it is a target that does not document itself there — so it produces no row
//! and no warning. A probe that *fails* produces a warning, because a connection error
//! during collection is worth knowing about and an HTML page is not.
//!
//! The fetch is injected and returns `Option<(status, body)>`: `None` means the request
//! itself failed.

use crate::openapi::{looks_like_swagger, openapi_rows, Row};

/// The conventional places a spec lives.
pub const SPEC_PATHS: [&str; 5] = [
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
];

/// A probe result: status and body, or `None` when the request itself failed.
///
/// `FnMut` rather than `Fn`: the caller's transport keeps a connection pool, and a probe
/// that cannot mutate it cannot reuse anything.
pub type Probe<'a> = dyn FnMut(&str) -> Option<(u16, Vec<u8>)> + 'a;

/// What a collection pass produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collected {
    pub rows: Vec<Row>,
    /// The URL each spec came from, so a caller can record where it read it.
    pub specs: Vec<String>,
    pub warnings: Vec<String>,
}

/// Probe `base` for a spec and return every row the documents produce.
pub fn collect_openapi(base: &str, host: &str, fetch: &mut Probe<'_>) -> Collected {
    let base = base.trim_end_matches('/');
    let mut out = Collected::default();

    for path in SPEC_PATHS {
        let url = format!("{base}{path}");
        let Some((status, body)) = fetch(&url) else {
            out.warnings
                .push(format!("openapi: {path} could not be fetched"));
            continue;
        };
        if status != 200 {
            continue;
        }
        // Cheap sniff before the parse: a spec is JSON containing one of three words, and
        // running the full parser over every HTML error page is wasted work.
        if !looks_like_swagger(&body) {
            continue;
        }
        if let Some((rows, _hash)) = openapi_rows(host, base, &url, &body) {
            out.specs.push(url.clone());
            out.rows.extend(rows);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{"openapi":"3.0.0","info":{"title":"API","version":"1"},
        "paths":{"/v1/items":{"get":{"summary":"List items"}}}}"#;

    #[test]
    fn a_spec_found_at_a_conventional_path_becomes_rows() {
        let mut fetch = |url: &str| -> Option<(u16, Vec<u8>)> {
            if url.ends_with("/openapi.json") {
                Some((200, SPEC.as_bytes().to_vec()))
            } else {
                Some((404, b"not found".to_vec()))
            }
        };

        let collected = collect_openapi("https://api.test/", "api.test", &mut fetch);
        assert_eq!(collected.specs, vec!["https://api.test/openapi.json"]);
        assert_eq!(
            collected
                .rows
                .iter()
                .filter(|row| row.kind == "path")
                .count(),
            1
        );
        assert!(collected.warnings.is_empty(), "{:?}", collected.warnings);
    }

    #[test]
    fn an_html_page_is_not_a_failure_and_not_a_row() {
        let mut fetch = |_url: &str| Some((200, b"<html>welcome</html>".to_vec()));
        let collected = collect_openapi("https://app.test", "app.test", &mut fetch);

        assert!(collected.rows.is_empty());
        assert!(
            collected.warnings.is_empty(),
            "a site that does not document itself is not an error"
        );
    }

    #[test]
    fn a_failed_request_is_a_warning() {
        let mut fetch = |_url: &str| None;
        let collected = collect_openapi("https://down.test", "down.test", &mut fetch);
        assert_eq!(collected.warnings.len(), SPEC_PATHS.len());
    }

    #[test]
    fn a_non_200_response_is_skipped_quietly() {
        let mut fetch = |_url: &str| Some((403, SPEC.as_bytes().to_vec()));
        let collected = collect_openapi("https://api.test", "api.test", &mut fetch);
        assert!(collected.rows.is_empty());
        assert!(collected.warnings.is_empty());
    }

    #[test]
    fn the_trailing_slash_on_the_base_does_not_double() {
        let seen = std::cell::RefCell::new(Vec::new());
        let mut fetch = |url: &str| {
            seen.borrow_mut().push(url.to_string());
            Some((404, Vec::new()))
        };
        collect_openapi("https://api.test/", "api.test", &mut fetch);
        let seen = seen.into_inner();
        assert!(
            seen.iter().all(|url| !url.contains("//openapi")),
            "{seen:?}"
        );
    }
}
