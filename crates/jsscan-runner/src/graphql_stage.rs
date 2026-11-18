//! The GraphQL stage: fingerprint, introspect, persist fields and schema findings.
//!
//! Ported from the `OnParams`/`OnFindings` half of Go's crawl loop. The probe
//! itself lives in `jsscan-crawl` and carries the GET-first rule; this wires it
//! to the scan's POST transport, the identity headers, the params table and the
//! signals analyser. It runs only when the scan opted into active confirmation.

use std::time::Duration;

use jsscan_store::Store;
use serde_json::json;

/// How many endpoints one scan probes. The Go path is bounded by the crawl;
/// this is the explicit budget for a post-crawl pass.
pub const MAX_ENDPOINTS: usize = 5;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub endpoints: usize,
    pub params: usize,
    pub findings: usize,
    pub warnings: Vec<String>,
}

/// Probe each endpoint and persist what confirmed.
pub fn run<F>(
    store: &Store,
    scan_id: &str,
    endpoints: &[String],
    identity: &[(String, String)],
    mut fetch: F,
) -> Report
where
    F: FnMut(&str, &str, &[(String, String)], &[u8]) -> Result<(u16, Vec<u8>), String>,
{
    let mut report = Report::default();
    let mut seen = std::collections::HashSet::new();
    let selected: Vec<&String> = endpoints
        .iter()
        .filter(|url| seen.insert((*url).clone()))
        .take(MAX_ENDPOINTS)
        .collect();

    for url in selected {
        report.endpoints += 1;
        let mut adapter = |method: &str, url: &str, headers: &[(String, String)], body: &[u8]| {
            let mut all = headers.to_vec();
            for (name, value) in identity {
                if !all
                    .iter()
                    .any(|(known, _)| known.eq_ignore_ascii_case(name))
                {
                    all.push((name.clone(), value.clone()));
                }
            }
            fetch(method, url, &all, body)
        };
        let result = jsscan_crawl::graphql::probe(&mut adapter, url);
        if !result.is_graphql {
            continue;
        }

        // A 401 on __typename followed by a 200 on __schema means the endpoint
        // gates the cheap query and leaves introspection open — a finding in
        // its own right, whatever the full probe did.
        if result.schema_exposed_unauth {
            let mut exposed = vec![jsscan_signals::Finding {
                kind: jsscan_signals::KIND_GRAPHQL.to_string(),
                severity: jsscan_signals::SEV_HIGH.to_string(),
                score: 0,
                host: jsscan_crawl::normalize::host_of(url),
                url: url.clone(),
                param: String::new(),
                evidence: "{__schema{queryType{name}}}".to_string(),
                detail: "graphql_schema_exposed_unauthenticated — __schema answered after the __typename probe returned 401"
                    .to_string(),
            }];
            jsscan_signals::score(&mut exposed);
            report.findings += store_findings(store, scan_id, &exposed);
        }

        if result.introspected && !result.params.is_empty() {
            report.params += store_params(store, scan_id, &result.params);
            report.warnings.push(format!(
                "GraphQL introspection enabled on {url}: {} schema fields extracted",
                result.params.len()
            ));
        } else {
            let mut note = format!("GraphQL endpoint {url}: introspection disabled");
            if result.apq_enabled {
                note.push_str(", APQ enabled");
            }
            if !result.suggestions.is_empty() {
                note.push_str("; ");
                note.push_str(&result.suggestions.join(" | "));
            }
            report.warnings.push(note);
            if let Some(error) = &result.error {
                report.warnings.push(format!("{url}: {error}"));
            }
        }

        if !result.schema_json.is_empty() {
            let mut found = jsscan_signals::analyze_graphql(url, &result.schema_json);
            jsscan_signals::score(&mut found);
            report.findings += store_findings(store, scan_id, &found);
        }
    }
    report
}

fn store_params(store: &Store, scan_id: &str, params: &[jsscan_crawl::GraphQLParam]) -> usize {
    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut written = 0;
    for param in params {
        let host = jsscan_crawl::normalize::host_of(&param.endpoint);
        if host.is_empty() {
            continue;
        }
        let row = match serde_json::from_value::<jsscan_core::model::ParamRow>(json!({
            "host": host,
            "param_name": param.name,
            "source_url": param.source_url,
            "param_type": param.kind,
            "http_method": param.method,
            "endpoint": param.endpoint,
            "body_shape": param.body_shape,
            "content_type": param.content_type,
            "bound": param.bound,
            "value_kind": param.value_kind,
            "occurrences": param.occurrences,
        })) {
            Ok(row) => row,
            Err(_) => continue,
        };
        if writer.add_param(row).is_ok() {
            written += 1;
        }
    }
    if writer.flush().is_err() {
        return 0;
    }
    written
}

fn store_findings(store: &Store, scan_id: &str, findings: &[jsscan_signals::Finding]) -> usize {
    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut written = 0;
    for finding in findings {
        let row = match serde_json::from_value::<jsscan_core::model::FindingRow>(json!({
            "kind": finding.kind,
            "severity": finding.severity,
            "score": finding.score,
            "host": finding.host,
            "url": finding.url,
            "param": finding.param,
            "evidence": finding.evidence,
            "detail": finding.detail,
        })) {
            Ok(row) => row,
            Err(_) => continue,
        };
        if writer.add_finding(row).is_ok() {
            written += 1;
        }
    }
    if writer.flush().is_err() {
        return 0;
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    const SCHEMA: &str = r#"{"data":{"__schema":{
        "queryType":{"name":"Query"},"mutationType":null,
        "types":[{"name":"Query","kind":"OBJECT","fields":[
          {"name":"user","args":[{"name":"id"}]},
          {"name":"passwordReset","args":[]}
        ]}]}}}"#;

    fn store_with_scan(dir: &TestDir) -> Store {
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store
    }

    fn fake(
        method: &str,
        url: &str,
        _headers: &[(String, String)],
        _body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        if method == "POST" {
            return Ok((200, SCHEMA.as_bytes().to_vec()));
        }
        let _ = url;
        Ok((200, br#"{"data":{"__typename":"Query"}}"#.to_vec()))
    }

    #[test]
    fn a_confirmed_endpoint_stores_its_fields() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let report = run(
            &store,
            "s1",
            &["https://a.test/graphql".to_string()],
            &[],
            fake,
        );

        assert_eq!(report.endpoints, 1);
        assert!(report.params >= 3, "{report:?}");
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("introspection enabled")));

        let params = jsscan_store::load_table(&store, "scan_params", "s1").expect("params");
        assert!(params.iter().any(|row| row.to_string().contains("user.id")));
    }

    #[test]
    fn a_page_that_is_not_graphql_stores_nothing() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let report = run(
            &store,
            "s1",
            &["https://a.test/graphql".to_string()],
            &[],
            |_method, _url, _headers, _body| Ok((200, b"<html>nope</html>".to_vec())),
        );

        assert_eq!(report.endpoints, 1);
        assert_eq!(report.params, 0);
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn a_401_then_open_schema_persists_the_exposed_finding() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let report = run(
            &store,
            "s1",
            &["https://a.test/graphql".to_string()],
            &[],
            |method: &str, url: &str, _headers: &[(String, String)], _body: &[u8]| {
                if method == "POST" {
                    return Ok((200, SCHEMA.as_bytes().to_vec()));
                }
                if url.contains("queryType") {
                    return Ok((
                        200,
                        br#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#.to_vec(),
                    ));
                }
                Ok((401, br#"{"errors":[{"message":"unauthorized"}]}"#.to_vec()))
            },
        );

        assert!(report.findings >= 1, "{report:?}");
        let findings = jsscan_store::load_table(&store, "scan_findings", "s1").expect("findings");
        assert!(
            findings.iter().any(|row| row
                .to_string()
                .contains("graphql_schema_exposed_unauthenticated")),
            "{findings:?}"
        );
    }

    #[test]
    fn the_endpoint_budget_is_five() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let endpoints: Vec<String> = (0..10)
            .map(|index| format!("https://a.test/graphql/{index}"))
            .collect();
        let mut calls = 0;
        let report = run(
            &store,
            "s1",
            &endpoints,
            &[],
            |method, url, headers, body| {
                calls += 1;
                fake(method, url, headers, body)
            },
        );
        assert_eq!(report.endpoints, MAX_ENDPOINTS);
        // Each confirmed endpoint costs the typename GET and the introspection POST.
        assert_eq!(calls, MAX_ENDPOINTS * 2);
    }
}
