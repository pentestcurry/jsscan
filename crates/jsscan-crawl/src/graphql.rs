//! The GraphQL probe: fingerprint first, introspect only what answered.
//!
//! Ported from `internal/crawl/graphql.go`. The GET-first rule is load-bearing:
//! a URL a script merely names is not proof of an endpoint, so the probe sends
//! `?query={__typename}` (or the one-request APQ GET) and only POSTs the full
//! introspection query after one of those confirms a GraphQL server. A generic
//! JSON error is not confirmation.

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The standard introspection query.
pub const INTROSPECTION_QUERY: &str = r#"query {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      kind
      fields {
        name
        args {
          name
          type {
            name
            kind
            ofType {
              name
              kind
            }
          }
        }
      }
    }
  }
}"#;

const TYPENAME_QUERY: &str = "{__typename}";
/// The one-query schema check sent only after the fingerprint probe answers
/// 401: small enough to be cheap, and its answer proves introspection is open.
const SCHEMA_PROBE_QUERY: &str = "{__schema{queryType{name}}}";
const MAX_SUGGESTIONS: usize = 3;
const MAX_SUGGESTION_CHARS: usize = 160;
const USER_AGENT: &str = "jsscan/1.0 (authorized security assessment)";

/// One extracted field or argument, in the shape the params table takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphQLParam {
    pub name: String,
    pub kind: String,
    pub source_url: String,
    pub method: String,
    pub endpoint: String,
    pub body_shape: String,
    pub content_type: String,
    pub bound: bool,
    pub value_kind: String,
    pub occurrences: u32,
}

/// What one probe found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResult {
    pub url: String,
    pub is_graphql: bool,
    pub introspected: bool,
    pub params: Vec<GraphQLParam>,
    pub schema_json: Vec<u8>,
    pub typename: String,
    pub apq_enabled: bool,
    pub suggestions: Vec<String>,
    /// True when the `__typename` probe was refused with 401 but a single
    /// `{__schema{queryType{name}}}` retry answered 200 — the endpoint gates
    /// the cheap query and leaves introspection open.
    pub schema_exposed_unauth: bool,
    pub error: Option<String>,
}

/// `(status, body)`, or the transport failure.
pub type Fetch<'a> =
    dyn FnMut(&str, &str, &[(String, String)], &[u8]) -> Result<(u16, Vec<u8>), String> + 'a;

#[derive(Debug, Default, Deserialize)]
struct Envelope {
    #[serde(default)]
    data: Option<SchemaData>,
    #[serde(default)]
    errors: Vec<GraphQLError>,
}

#[derive(Debug, Default, Deserialize)]
struct SchemaData {
    #[serde(rename = "__schema", default)]
    schema: Schema,
}

#[derive(Debug, Default, Deserialize)]
struct Schema {
    #[serde(rename = "queryType", default)]
    query_type: Option<TypeRef>,
    #[serde(rename = "mutationType", default)]
    mutation_type: Option<TypeRef>,
    #[serde(default)]
    types: Vec<Type>,
}

#[derive(Debug, Default, Deserialize)]
struct TypeRef {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
struct Type {
    #[serde(default)]
    name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    fields: Vec<Field>,
}

#[derive(Debug, Default, Deserialize)]
struct Field {
    #[serde(default)]
    name: String,
    #[serde(default)]
    args: Vec<InputValue>,
}

#[derive(Debug, Default, Deserialize)]
struct InputValue {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default, Deserialize, Clone, PartialEq, Eq)]
pub struct GraphQLError {
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Default, Deserialize)]
struct TypenameEnvelope {
    #[serde(default)]
    data: Option<TypenameData>,
    #[serde(default)]
    errors: Vec<GraphQLError>,
}

#[derive(Debug, Default, Deserialize)]
struct TypenameData {
    #[serde(rename = "__typename", default)]
    typename: String,
}

/// Whether a URL's *path* is one of the discovery paths. Not a substring: the
/// old `Contains` marked every `/static/graphql-client.js` as an endpoint.
pub fn is_graphql_endpoint(raw_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw_url) else {
        return false;
    };
    let path = parsed.path().to_lowercase();
    let path = path.trim_end_matches('/');
    const PATHS: [&str; 11] = [
        "/graphql",
        "/api/graphql",
        "/gql",
        "/v1/graphql",
        "/v2/graphql",
        "/graph",
        "/graphiql",
        "/api/graphiql",
        "/query",
        "/graphql/console",
        "/graphql.php",
    ];
    PATHS
        .iter()
        .any(|known| path == *known || path.starts_with(&format!("{known}/")))
}

/// Whether a response body looks GraphQL-shaped.
pub fn is_graphql_response(body: &str, content_type: &str) -> bool {
    let body = body.to_lowercase();
    let content_type = content_type.to_lowercase();

    if (content_type.contains("application/graphql") || content_type.contains("application/json"))
        && (body.contains("graphql")
            || body.contains("__schema")
            || body.contains("__typename")
            || body.contains("extensions"))
    {
        return true;
    }

    body.contains("graphql")
        && (body.contains("syntax error")
            || body.contains("validation failed")
            || body.contains("cannot query field")
            || body.contains("unknown field"))
}

/// Send the full introspection POST. Returns the params and the raw schema body.
pub fn introspect(
    fetch: &mut Fetch<'_>,
    endpoint: &str,
) -> Result<(Vec<GraphQLParam>, Vec<u8>), String> {
    let body = serde_json::to_vec(&serde_json::json!({ "query": INTROSPECTION_QUERY }))
        .map_err(|error| error.to_string())?;
    let headers = [
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Accept".to_string(), "application/json".to_string()),
        ("User-Agent".to_string(), USER_AGENT.to_string()),
    ];
    let (status, raw) = fetch("POST", endpoint, &headers, &body)?;
    if status != 200 {
        return Err(format!("graphql introspection failed with status {status}"));
    }
    let envelope: Envelope = serde_json::from_slice(&raw)
        .map_err(|error| format!("graphql introspection decode: {error}"))?;
    if !envelope.errors.is_empty() {
        return Err(format!(
            "graphql introspection errors: {:?}",
            envelope
                .errors
                .iter()
                .map(|error| error.message.as_str())
                .collect::<Vec<_>>()
        ));
    }
    let Some(data) = envelope.data else {
        return Err("no schema data in response".to_string());
    };
    let params = extract_params(&data.schema, endpoint);
    Ok((params, raw))
}

fn extract_params(schema: &Schema, endpoint: &str) -> Vec<GraphQLParam> {
    let mut params = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(query) = &schema.query_type {
        for kind in &schema.types {
            if kind.name != query.name || kind.kind != "OBJECT" {
                continue;
            }
            for field in &kind.fields {
                let key = format!("query:{}", field.name);
                if seen.insert(key) {
                    params.push(param(
                        field.name.clone(),
                        endpoint,
                        format!(r#"{{"query":"{}"}}"#, field.name),
                    ));
                }
                for arg in &field.args {
                    let key = format!("query:{}:{}", field.name, arg.name);
                    if seen.insert(key) {
                        params.push(param(
                            format!("{}.{}", field.name, arg.name),
                            endpoint,
                            format!(
                                r#"{{"query":"{}","variables":{{{}}}}}"#,
                                field.name, arg.name
                            ),
                        ));
                    }
                }
            }
        }
    }

    if let Some(mutation) = &schema.mutation_type {
        for kind in &schema.types {
            if kind.name != mutation.name || kind.kind != "OBJECT" {
                continue;
            }
            for field in &kind.fields {
                let key = format!("mutation:{}", field.name);
                if seen.insert(key) {
                    params.push(param(
                        field.name.clone(),
                        endpoint,
                        format!(r#"{{"mutation":"{}"}}"#, field.name),
                    ));
                }
                for arg in &field.args {
                    let key = format!("mutation:{}:{}", field.name, arg.name);
                    if seen.insert(key) {
                        params.push(param(
                            format!("{}.{}", field.name, arg.name),
                            endpoint,
                            format!(
                                r#"{{"mutation":"{}","variables":{{{}}}}}"#,
                                field.name, arg.name
                            ),
                        ));
                    }
                }
            }
        }
    }

    params
}

fn param(name: String, endpoint: &str, body_shape: String) -> GraphQLParam {
    GraphQLParam {
        value_kind: crate::observed::kind_from_placeholder_name(&name).to_string(),
        name,
        kind: "graphql".to_string(),
        source_url: endpoint.to_string(),
        method: "POST".to_string(),
        endpoint: endpoint.to_string(),
        body_shape,
        content_type: "application/json".to_string(),
        bound: true,
        occurrences: 1,
    }
}

/// Probe an endpoint without writing to one it has not fingerprinted.
pub fn probe(fetch: &mut Fetch<'_>, endpoint: &str) -> ProbeResult {
    let mut result = ProbeResult {
        url: endpoint.to_string(),
        ..ProbeResult::default()
    };

    let (typename, confirmed, errors, probe_status) = typename_probe(fetch, endpoint);
    if confirmed {
        result.is_graphql = true;
        result.typename = typename;
        result.suggestions = bounded_suggestions(&errors);
    }
    if !result.is_graphql && probe_status == 401 {
        // A protected endpoint can still answer __schema without credentials —
        // the gate sits on the cheap query, not on introspection. One bounded
        // GET retry, never more; only a 401 on the fingerprint probe earns it,
        // not a 403 or a 404.
        if let Ok((status, body)) = fetch_get(fetch, endpoint, &[("query", SCHEMA_PROBE_QUERY)]) {
            if status == 200 && String::from_utf8_lossy(&body).contains("queryType") {
                result.is_graphql = true;
                result.schema_exposed_unauth = true;
            }
        }
    }
    if !result.is_graphql {
        let (enabled, apq_confirmed, apq_errors) = apq_probe(fetch, endpoint);
        if apq_confirmed {
            result.is_graphql = true;
            result.apq_enabled = enabled;
            if result.suggestions.is_empty() {
                result.suggestions = bounded_suggestions(&apq_errors);
            }
        }
    }
    if !result.is_graphql {
        return result;
    }

    match introspect(fetch, endpoint) {
        Ok((params, schema)) => {
            result.introspected = true;
            result.params = params;
            result.schema_json = schema;
        }
        Err(error) => result.error = Some(error),
    }
    result
}

fn typename_probe(fetch: &mut Fetch<'_>, endpoint: &str) -> (String, bool, Vec<GraphQLError>, u16) {
    let Ok((status, body)) = fetch_get(fetch, endpoint, &[("query", TYPENAME_QUERY)]) else {
        return (String::new(), false, Vec::new(), 0);
    };
    if status == 0 {
        return (String::new(), false, Vec::new(), 0);
    }
    let Ok(envelope) = serde_json::from_slice::<TypenameEnvelope>(&body) else {
        return (String::new(), false, Vec::new(), status);
    };
    if let Some(data) = &envelope.data {
        if !data.typename.is_empty() {
            return (data.typename.clone(), true, envelope.errors, status);
        }
    }
    if !envelope.errors.is_empty() && looks_graphql_error(&envelope.errors) {
        return (String::new(), true, envelope.errors, status);
    }
    (String::new(), false, Vec::new(), status)
}

fn apq_probe(fetch: &mut Fetch<'_>, endpoint: &str) -> (bool, bool, Vec<GraphQLError>) {
    let digest = Sha256::digest(TYPENAME_QUERY.as_bytes());
    let extensions = format!(
        r#"{{"persistedQuery":{{"version":1,"sha256Hash":"{:x}"}}}}"#,
        digest
    );
    let Ok((status, body)) = fetch_get(fetch, endpoint, &[("extensions", &extensions)]) else {
        return (false, false, Vec::new());
    };
    if status == 0 {
        return (false, false, Vec::new());
    }
    let Ok(envelope) = serde_json::from_slice::<TypenameEnvelope>(&body) else {
        return (false, false, Vec::new());
    };
    if envelope.data.is_some() {
        return (true, true, envelope.errors);
    }
    let mut enabled = false;
    let mut graphql = false;
    for error in &envelope.errors {
        let message = error.message.to_lowercase();
        if message.contains("persistedquerynotfound") {
            enabled = true;
            graphql = true;
        }
        if message.contains("persistedquerynotsupported") {
            graphql = true;
        }
    }
    (enabled, graphql, envelope.errors)
}

fn fetch_get(
    fetch: &mut Fetch<'_>,
    endpoint: &str,
    params: &[(&str, &str)],
) -> Result<(u16, Vec<u8>), String> {
    let mut parsed = url::Url::parse(endpoint).map_err(|error| error.to_string())?;
    {
        let mut query = parsed.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
    }
    let headers = [
        ("Accept".to_string(), "application/json".to_string()),
        ("User-Agent".to_string(), USER_AGENT.to_string()),
    ];
    fetch("GET", parsed.as_str(), &headers, &[])
}

fn looks_graphql_error(errors: &[GraphQLError]) -> bool {
    const MARKERS: [&str; 8] = [
        "graphql",
        "cannot query field",
        "syntax error",
        "did you mean",
        "persistedquery",
        "must provide query",
        "introspection",
        "schema",
    ];
    errors.iter().any(|error| {
        let message = error.message.to_lowercase();
        MARKERS.iter().any(|marker| message.contains(marker))
    })
}

fn bounded_suggestions(errors: &[GraphQLError]) -> Vec<String> {
    let mut out = Vec::new();
    for error in errors {
        let message = error.message.to_lowercase();
        if !message.contains("did you mean") && !message.contains("suggest") {
            continue;
        }
        let trimmed = error.message.trim();
        let mut chars: Vec<char> = trimmed.chars().collect();
        if chars.len() > MAX_SUGGESTION_CHARS {
            chars.truncate(MAX_SUGGESTION_CHARS);
            chars.push('…');
        }
        out.push(chars.into_iter().collect());
        if out.len() >= MAX_SUGGESTIONS {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        calls: RefCell<Vec<(String, String, Vec<u8>)>>,
        typename: &'static str,
        apq_error: Option<&'static str>,
        introspect: Option<&'static str>,
    }

    impl Fake {
        fn new(typename: &'static str, introspect: Option<&'static str>) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                typename,
                apq_error: None,
                introspect,
            }
        }

        #[allow(clippy::type_complexity)]
        fn fetch(
            &self,
        ) -> impl FnMut(&str, &str, &[(String, String)], &[u8]) -> Result<(u16, Vec<u8>), String> + '_
        {
            move |method: &str, url: &str, _headers: &[(String, String)], body: &[u8]| {
                self.calls
                    .borrow_mut()
                    .push((method.to_string(), url.to_string(), body.to_vec()));
                if method == "POST" {
                    return match self.introspect {
                        Some(raw) => Ok((200, raw.as_bytes().to_vec())),
                        None => Ok((500, Vec::new())),
                    };
                }
                if self.typename.is_empty() && self.apq_error.is_none() {
                    return Ok((200, b"<html>not graphql</html>".to_vec()));
                }
                if url.contains("persistedQuery") {
                    let message = self.apq_error.unwrap_or("PersistedQueryNotFound");
                    return Ok((
                        200,
                        format!(r#"{{"errors":[{{"message":"{message}"}}]}}"#).into_bytes(),
                    ));
                }
                Ok((
                    200,
                    format!(r#"{{"data":{{"__typename":"{}"}}}}"#, self.typename).into_bytes(),
                ))
            }
        }
    }

    const SCHEMA: &str = r#"{"data":{"__schema":{
        "queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},
        "types":[
          {"name":"Query","kind":"OBJECT","fields":[
            {"name":"user","args":[{"name":"id","type":{"name":"ID","kind":"SCALAR"}}]}
          ]},
          {"name":"Mutation","kind":"OBJECT","fields":[{"name":"login","args":[]}]}
        ]}}}"#;

    #[test]
    fn endpoint_matching_is_by_path_not_substring() {
        for url in [
            "https://a.test/graphql",
            "https://a.test/api/graphql/",
            "https://a.test/query",
            "https://a.test/v1/graphql/x",
        ] {
            assert!(is_graphql_endpoint(url), "{url}");
        }
        for url in [
            "https://a.test/static/graphql-client.js",
            "https://a.test/graphqlsomething",
            "https://a.test/",
        ] {
            assert!(!is_graphql_endpoint(url), "{url}");
        }
    }

    #[test]
    fn a_graphql_shaped_response_is_recognised() {
        assert!(is_graphql_response(
            r#"{"errors":[{"message":"GraphQL error: Cannot query field x"}]}"#,
            "application/json"
        ));
        assert!(is_graphql_response(
            "GraphQL syntax error near line 1",
            "text/plain"
        ));
        assert!(!is_graphql_response(r#"{"ok":true}"#, "application/json"));
    }

    #[test]
    fn a_confirmed_endpoint_is_introspected_and_its_fields_extracted() {
        let fake = Fake::new("Query", Some(SCHEMA));
        let mut fetch = fake.fetch();
        let result = probe(&mut fetch, "https://a.test/graphql");

        assert!(result.is_graphql);
        assert!(result.introspected);
        assert_eq!(result.typename, "Query");
        assert!(result
            .params
            .iter()
            .any(|param| param.name == "user" && param.kind == "graphql"));
        assert!(result.params.iter().any(|param| param.name == "user.id"));
        assert!(result.params.iter().any(|param| param.name == "login"));
        let calls = fake.calls.borrow();
        assert_eq!(calls[0].0, "GET");
        assert!(calls[0].1.contains("__typename"));
        assert_eq!(calls.last().map(|call| call.0.as_str()), Some("POST"));
    }

    #[test]
    fn a_page_that_is_not_graphql_is_never_posted_to() {
        let fake = Fake::new("", Some(SCHEMA));
        let mut fetch = fake.fetch();
        let result = probe(&mut fetch, "https://a.test/graphql");

        assert!(!result.is_graphql);
        assert!(!result.introspected);
        assert!(fake
            .calls
            .borrow()
            .iter()
            .all(|(method, _, _)| method == "GET"));
    }

    #[test]
    fn an_apq_answer_confirms_the_endpoint() {
        let fake = Fake {
            apq_error: Some("PersistedQueryNotFound"),
            ..Fake::new("", Some(SCHEMA))
        };
        let mut fetch = fake.fetch();
        let result = probe(&mut fetch, "https://a.test/graphql");

        assert!(result.is_graphql);
        assert!(result.apq_enabled);
        assert!(result.introspected);
    }

    #[test]
    fn a_refused_introspection_is_reported_without_a_schema() {
        let fake = Fake::new("Query", None);
        let mut fetch = fake.fetch();
        let result = probe(&mut fetch, "https://a.test/graphql");

        assert!(result.is_graphql);
        assert!(!result.introspected);
        assert!(result.error.is_some());
        assert!(result.schema_json.is_empty());
    }

    #[test]
    fn suggestions_are_bounded_in_count_and_length() {
        let long = format!("Did you mean {}", "x".repeat(400));
        let errors = vec![
            GraphQLError {
                message: long.clone(),
            },
            GraphQLError {
                message: long.clone(),
            },
            GraphQLError {
                message: long.clone(),
            },
            GraphQLError { message: long },
        ];
        let suggestions = bounded_suggestions(&errors);
        assert_eq!(suggestions.len(), 3);
        assert!(suggestions[0].chars().count() <= MAX_SUGGESTION_CHARS + 1);
    }

    #[test]
    fn a_401_typename_probe_earns_exactly_one_schema_retry() {
        let calls = std::cell::RefCell::new(Vec::<(String, String)>::new());
        let mut fetch = |method: &str, url: &str, _headers: &[(String, String)], _body: &[u8]| {
            calls
                .borrow_mut()
                .push((method.to_string(), url.to_string()));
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
        };
        let result = probe(&mut fetch, "https://a.test/graphql");

        assert!(result.is_graphql);
        assert!(result.schema_exposed_unauth);
        let retries = calls
            .borrow()
            .iter()
            .filter(|(method, url)| method == "GET" && url.contains("queryType"))
            .count();
        assert_eq!(retries, 1, "{:?}", calls.borrow());
    }

    #[test]
    fn a_403_typename_probe_never_retries_schema() {
        let calls = std::cell::RefCell::new(Vec::<(String, String)>::new());
        let mut fetch = |method: &str, url: &str, _headers: &[(String, String)], _body: &[u8]| {
            calls
                .borrow_mut()
                .push((method.to_string(), url.to_string()));
            Ok((403, b"forbidden".to_vec()))
        };
        let result = probe(&mut fetch, "https://a.test/graphql");

        assert!(!result.is_graphql);
        assert!(!result.schema_exposed_unauth);
        assert!(calls
            .borrow()
            .iter()
            .all(|(_, url)| !url.contains("queryType")));
    }

    #[test]
    fn a_200_typename_probe_does_not_retry_schema() {
        let fake = Fake::new("Query", Some(SCHEMA));
        let mut fetch = fake.fetch();
        let result = probe(&mut fetch, "https://a.test/graphql");

        assert!(result.is_graphql);
        assert!(!result.schema_exposed_unauth);
        assert!(fake
            .calls
            .borrow()
            .iter()
            .all(|(_, url, _)| !url.contains("queryType")));
    }
}
