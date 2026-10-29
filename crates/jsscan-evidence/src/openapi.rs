//! Evidence: what a target documents about itself without being crawled.
//!
//! An OpenAPI or Swagger document is the strongest evidence a host can offer — it lists
//! its own endpoints and methods, so those are operations that *exist*, not guesses. It
//! is also the only evidence kind whose parser needs no I/O at all: the document is
//! bytes, and everything derived from it is deterministic.
//!
//! Two rows come out of one document:
//!
//! - **`kind: "spec"`** — the document itself, with its hash, so the same spec discovered
//!   twice is recognisably the same evidence.
//! - **`kind: "path"`** — one row per operation, with the method in capitals.
//!
//! The method whitelist is the part that is easy to get wrong: `paths` also contains
//! `parameters`, `servers`, `summary` and vendor extensions, and creating a row for a GET
//! called `parameters` would put a method in the database that no server accepts.
//!
//! Ported from `internal/evidence/openapi.go`.

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The source label every row carries.
pub const SOURCE_OPENAPI: &str = "openapi";

/// HTTP methods an operation may have. Anything else in a path item is metadata.
const METHODS: [&str; 8] = [
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];

/// One evidence row, before storage adds a timestamp and an id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row {
    pub source: String,
    pub host: String,
    pub kind: String,
    pub url: String,
    pub path: String,
    pub method: String,
    pub status_code: u16,
    pub title: String,
    pub detail: String,
    /// A short, displayable fact about the row — the archive's mimetype today. It is not
    /// a page title and not the raw detail body.
    pub note: String,
}

#[derive(Debug, Deserialize)]
struct Document {
    #[serde(default)]
    openapi: String,
    #[serde(default)]
    swagger: String,
    #[serde(default)]
    info: Info,
    #[serde(default)]
    paths: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Default, Deserialize)]
struct Info {
    #[serde(default)]
    title: String,
    #[serde(default)]
    version: String,
}

/// Would this body be worth parsing as a spec? Cheap, so it runs before the full parse.
pub fn looks_like_swagger(body: &[u8]) -> bool {
    let lowered = String::from_utf8_lossy(body).to_lowercase();
    lowered.contains("swagger") || lowered.contains("openapi") || lowered.contains("api-docs")
}

/// Every row a spec document produces, with the document's hash.
///
/// `None` when the body is not a spec — no version field, no `paths`, or not JSON. That
/// is not an error: a target that serves HTML at `/openapi.json` has simply not given us
/// a spec, and reporting it as a failure would fill the evidence table with noise.
pub fn openapi_rows(
    host: &str,
    base: &str,
    spec_url: &str,
    body: &[u8],
) -> Option<(Vec<Row>, [u8; 32])> {
    let document: Document = serde_json::from_slice(body).ok()?;
    if document.openapi.is_empty() && document.swagger.is_empty() {
        return None;
    }
    let paths = document.paths?;

    let title = format!("{} {}", document.info.title, document.info.version)
        .trim()
        .to_string();

    let mut rows = vec![Row {
        source: SOURCE_OPENAPI.to_string(),
        host: host.to_string(),
        kind: "spec".to_string(),
        url: spec_url.to_string(),
        status_code: 200,
        title: title.clone(),
        detail: String::from_utf8_lossy(body).into_owned(),
        ..Default::default()
    }];

    for (path, item) in &paths {
        let Some(object) = item.as_object() else {
            continue;
        };
        for (method, operation) in object {
            if !METHODS.contains(&method.to_lowercase().as_str()) {
                continue;
            }
            rows.push(Row {
                source: SOURCE_OPENAPI.to_string(),
                host: host.to_string(),
                kind: "path".to_string(),
                url: format!("{base}{path}"),
                path: path.clone(),
                method: method.to_uppercase(),
                status_code: 0,
                title: operation_title(operation),
                detail: operation.to_string(),
                ..Default::default()
            });
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(body);
    Some((rows, hasher.finalize().into()))
}

/// The label for an operation: summary, then operationId, then description.
pub fn operation_title(operation: &serde_json::Value) -> String {
    for key in ["summary", "operationId", "description"] {
        if let Some(value) = operation.get(key).and_then(|value| value.as_str()) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{
        "openapi": "3.0.0",
        "info": {"title": "Payments API", "version": "1.2"},
        "paths": {
            "/v1/charges": {
                "get": {"summary": "List charges"},
                "post": {"operationId": "createCharge"},
                "parameters": [{"name": "id"}]
            },
            "/v1/refunds": {"get": {"description": "Refund list"}}
        }
    }"#;

    #[test]
    fn a_spec_yields_one_document_row_and_one_row_per_operation() {
        let (rows, hash) = openapi_rows(
            "api.test",
            "https://api.test",
            "https://api.test/openapi.json",
            SPEC.as_bytes(),
        )
        .expect("parsed");

        let spec: Vec<&Row> = rows.iter().filter(|row| row.kind == "spec").collect();
        let paths: Vec<&Row> = rows.iter().filter(|row| row.kind == "path").collect();
        assert_eq!(spec.len(), 1);
        assert_eq!(spec[0].title, "Payments API 1.2");
        assert_eq!(paths.len(), 3, "two on /v1/charges, one on /v1/refunds");
        assert_ne!(hash, [0u8; 32]);
    }

    #[test]
    fn path_metadata_is_not_an_operation() {
        let (rows, _) =
            openapi_rows("api.test", "https://api.test", "s", SPEC.as_bytes()).expect("parsed");
        assert!(
            !rows.iter().any(|row| row.method == "PARAMETERS"),
            "a path item also carries parameters, servers and vendor extensions"
        );
        assert!(
            rows.iter()
                .all(|row| row.kind != "path"
                    || METHODS.contains(&row.method.to_lowercase().as_str()))
        );
    }

    #[test]
    fn the_method_is_uppercased_and_the_url_joined() {
        let (rows, _) =
            openapi_rows("api.test", "https://api.test", "s", SPEC.as_bytes()).expect("parsed");
        let charge = rows
            .iter()
            .find(|row| row.path == "/v1/charges" && row.method == "POST")
            .expect("post");
        assert_eq!(charge.url, "https://api.test/v1/charges");
    }

    #[test]
    fn a_title_falls_back_from_summary_to_operation_id_to_description() {
        let (rows, _) =
            openapi_rows("api.test", "https://api.test", "s", SPEC.as_bytes()).expect("parsed");
        let titles: Vec<&str> = rows
            .iter()
            .filter(|row| row.kind == "path")
            .map(|row| row.title.as_str())
            .collect();
        assert!(titles.contains(&"List charges"));
        assert!(titles.contains(&"createCharge"));
        assert!(titles.contains(&"Refund list"));
    }

    #[test]
    fn a_document_without_a_version_or_paths_is_not_a_spec() {
        assert!(openapi_rows("h", "b", "s", br#"{"paths":{}}"#).is_none());
        assert!(openapi_rows("h", "b", "s", br#"{"openapi":"3.0.0"}"#).is_none());
        assert!(openapi_rows("h", "b", "s", b"<html>").is_none());
    }

    #[test]
    fn a_swagger_2_document_still_parses() {
        let body = br#"{"swagger":"2.0","paths":{"/x":{"get":{}}}}"#;
        let (rows, _) = openapi_rows("h", "https://h", "s", body).expect("parsed");
        assert_eq!(rows.iter().filter(|row| row.kind == "path").count(), 1);
    }

    #[test]
    fn the_cheap_sniff_matches_the_three_conventions() {
        assert!(looks_like_swagger(br#"{"openapi":"3"}"#));
        assert!(looks_like_swagger(br#"{"swagger":"2.0"}"#));
        assert!(looks_like_swagger(b"<a href='/api-docs'>docs</a>"));
        assert!(!looks_like_swagger(b"<html>hello</html>"));
    }
}
