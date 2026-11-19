//! `/api/scans/{id}/export` — the whole scan, in the shape a reader asked for.
//!
//! Ported from `handleExport` and the OpenAPI/Postman builders. Every format reads the
//! same full-scan composite: the shell's header fields plus the row arrays. The text
//! formats are the ones an operator actually pastes into another tool — a wordlist, a
//! skeleton list, a key-checker line — and the two collection formats turn verified routes
//! and parameter rows into OpenAPI 3.0.3 and Postman v2.1 without inventing a request.
//!
//! A row array is omitted when empty, matching Go's `omitempty` on those fields; the scope
//! object is always present, because a reader needs to know the boundary even when no row
//! crossed it.

use jsscan_store::Store;
use serde_json::{json, Map, Value};

use crate::{Request, Response};

const FORMATS: &str = "format must be json, names, alive, alive-all, excluded, urls, urls-all, js, routes, takeovers, cnames, params, params-wordlist, skeletons, routes-verified, openapi, postman, evidence, secrets, secrets-high, secrets-signal or secrets-values";

#[allow(clippy::expect_used)]
pub fn export(store: &Store, request: &Request, id: &str) -> Response {
    let format = query(request, "format").unwrap_or_else(|| "json".to_string());
    let Some(scan) = read_full(store, id) else {
        return Response::json(404, json!({ "error": "scan not found" }));
    };
    let domain = scan["domain"].as_str().unwrap_or("").to_string();

    match format.as_str() {
        "json" => attachment(Response::json(200, scan), &format!("{domain}.json")),
        "names" => text_lines(names(&scan), &format!("{domain}-names.txt")),
        "alive" => text_lines(
            hosts(&scan)
                .iter()
                .filter(|host| host["status"] == "alive" && host["out_of_scope"] != true)
                .map(|host| host["host"].as_str().unwrap_or("").to_string())
                .collect(),
            &format!("{domain}-alive-inscope.txt"),
        ),
        "alive-all" => text_lines(
            hosts(&scan)
                .iter()
                .filter(|host| host["status"] == "alive")
                .map(|host| host["host"].as_str().unwrap_or("").to_string())
                .collect(),
            &format!("{domain}-alive-all.txt"),
        ),
        "excluded" => text_lines(
            array(&scan, "excluded")
                .iter()
                .map(|value| value.as_str().unwrap_or("").to_string())
                .collect(),
            &format!("{domain}-excluded.txt"),
        ),
        "urls" => text_lines(
            urls(&scan)
                .iter()
                .filter(|url| url["out_of_scope"] != true && url["kind"] != "route")
                .map(|url| url["url"].as_str().unwrap_or("").to_string())
                .collect(),
            &format!("{domain}-urls-inscope.txt"),
        ),
        "urls-all" => text_lines(
            urls(&scan)
                .iter()
                .filter(|url| url["kind"] != "route")
                .map(|url| url["url"].as_str().unwrap_or("").to_string())
                .collect(),
            &format!("{domain}-urls-all.txt"),
        ),
        "js" => text_lines(
            urls(&scan)
                .iter()
                .filter(|url| url["kind"] == "js" && url["out_of_scope"] != true)
                .map(|url| url["url"].as_str().unwrap_or("").to_string())
                .collect(),
            &format!("{domain}-js-inscope.txt"),
        ),
        "routes" => text_lines(
            urls(&scan)
                .iter()
                .filter(|url| url["kind"] == "route" && url["out_of_scope"] != true)
                .map(|url| url["url"].as_str().unwrap_or("").to_string())
                .collect(),
            &format!("{domain}-js-route-candidates.txt"),
        ),
        "routes-verified" => text_lines(
            verified_routes(&scan)
                .iter()
                .map(|url| {
                    format!(
                        "{}\t{}\t{}",
                        url["url"].as_str().unwrap_or(""),
                        url["method"].as_str().unwrap_or(""),
                        url["source"].as_str().unwrap_or("")
                    )
                })
                .collect(),
            &format!("{domain}-routes-verified.txt"),
        ),
        "takeovers" => text_lines(
            hosts(&scan)
                .iter()
                .filter(|host| {
                    host["takeover_vulnerable"] == true
                        && !host["takeover_provider"].as_str().unwrap_or("").is_empty()
                })
                .map(|host| {
                    format!(
                        "{}\t{}\t{}",
                        host["host"].as_str().unwrap_or(""),
                        host["cname"].as_str().unwrap_or(""),
                        host["takeover_provider"].as_str().unwrap_or("")
                    )
                })
                .collect(),
            &format!("{domain}-takeovers.txt"),
        ),
        "cnames" => text_lines(
            hosts(&scan)
                .iter()
                .filter(|host| !host["cname"].as_str().unwrap_or("").is_empty())
                .map(|host| {
                    format!(
                        "{}\t{}",
                        host["host"].as_str().unwrap_or(""),
                        host["cname"].as_str().unwrap_or("")
                    )
                })
                .collect(),
            &format!("{domain}-cnames.txt"),
        ),
        "params" => text_lines(
            params(&scan)
                .iter()
                .map(|param| {
                    format!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        text(param, "host"),
                        text(param, "param_name"),
                        text(param, "param_type"),
                        text(param, "http_method"),
                        text(param, "endpoint"),
                        text(param, "body_shape"),
                        text(param, "source_url")
                    )
                })
                .collect(),
            &format!("{domain}-params.txt"),
        ),
        "params-wordlist" => {
            let mut seen = std::collections::HashSet::new();
            let mut out = Vec::new();
            for param in params(&scan) {
                let name = text(param, "param_name");
                if !name.is_empty() && seen.insert(name.clone()) {
                    out.push(name);
                }
            }
            text_lines(out, &format!("{domain}-params-wordlist.txt"))
        }
        "skeletons" => text_lines(
            params(&scan)
                .iter()
                .filter_map(|param| {
                    let skeleton = text(param, "skeleton");
                    (!skeleton.is_empty()).then(|| format!("{}\t{skeleton}", text(param, "host")))
                })
                .collect(),
            &format!("{domain}-skeletons.txt"),
        ),
        "secrets" => text_lines(
            secrets(&scan)
                .iter()
                .map(|secret| {
                    format!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        text(secret, "type"),
                        text(secret, "severity"),
                        text(secret, "value"),
                        number(secret, "entropy"),
                        text(secret, "confidence"),
                        text(secret, "source_url"),
                        integer(secret, "line_number")
                    )
                })
                .collect(),
            &format!("{domain}-secrets.txt"),
        ),
        "secrets-high" => text_lines(
            secrets(&scan)
                .iter()
                .filter(|secret| {
                    matches!(text(secret, "severity").as_str(), "high" | "critical")
                        && !matches!(
                            text(secret, "policy_status").as_str(),
                            "DEMOTED_PUBLIC" | "INVALID_CHECKSUM"
                        )
                })
                .map(|secret| {
                    format!(
                        "{}\t{}\t{}\t{}",
                        text(secret, "type"),
                        text(secret, "value"),
                        number(secret, "entropy"),
                        text(secret, "source_url")
                    )
                })
                .collect(),
            &format!("{domain}-secrets-high.txt"),
        ),
        "secrets-signal" => {
            // The rollup's "worth a look" set, verbatim: typed findings only —
            // no unnamed entropy, no loose context guesses, nothing demoted to
            // info or a public/invalid policy verdict.
            let mut out = vec!["type\tvalue\tseverity\tverified\tsource_url".to_string()];
            for secret in secrets(&scan) {
                let kind = text(secret, "type");
                let policy = text(secret, "policy_status");
                if matches!(
                    kind.as_str(),
                    "high_entropy_string" | "credential_context_string"
                ) || text(secret, "severity") == "info"
                    || matches!(policy.as_str(), "DEMOTED_PUBLIC" | "INVALID_CHECKSUM")
                {
                    continue;
                }
                let verified = match secret.get("verified").and_then(Value::as_bool) {
                    Some(true) => "true".to_string(),
                    Some(false) => "false".to_string(),
                    None => String::new(),
                };
                out.push(format!(
                    "{}\t{}\t{}\t{}\t{}",
                    kind,
                    text(secret, "value"),
                    text(secret, "severity"),
                    verified,
                    text(secret, "source_url")
                ));
            }
            text_lines(out, &format!("{domain}-secrets-signal.tsv"))
        }
        "secrets-values" => {
            let mut order: Vec<String> = Vec::new();
            let mut first: std::collections::HashMap<String, (Value, i64)> =
                std::collections::HashMap::new();
            for secret in secrets(&scan) {
                let key = format!("{}\0{}", text(secret, "type"), text(secret, "value"));
                match first.get_mut(&key) {
                    Some((_, locations)) => *locations += 1,
                    None => {
                        order.push(key.clone());
                        first.insert(key, (secret.clone(), 1));
                    }
                }
            }
            let mut out =
                vec!["type\tvalue\tseverity\tverified\tlocations\tfirst_source".to_string()];
            for key in order {
                let (secret, locations) = first.remove(&key).expect("inserted above");
                let verified = match secret.get("verified").and_then(Value::as_bool) {
                    Some(true) => "true".to_string(),
                    Some(false) => "false".to_string(),
                    None => String::new(),
                };
                out.push(format!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    text(&secret, "type"),
                    text(&secret, "value"),
                    text(&secret, "severity"),
                    verified,
                    locations,
                    text(&secret, "source_url")
                ));
            }
            text_lines(out, &format!("{domain}-secrets-values.tsv"))
        }
        "evidence" => {
            let filter = jsscan_store::EvidenceFilter {
                limit: 1000,
                include_detail: true,
                ..jsscan_store::EvidenceFilter::default()
            };
            let rows = match jsscan_store::get_evidence(store, id, &filter) {
                Ok((rows, _)) => rows,
                Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
            };
            let summary = match jsscan_store::get_evidence_summary(store, id) {
                Ok(summary) => summary,
                Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
            };
            attachment(
                Response::json(
                    200,
                    json!({ "scan_id": id, "domain": domain, "summary": summary, "rows": rows }),
                ),
                &format!("{domain}-evidence.json"),
            )
        }
        "openapi" => attachment(
            Response::json(200, build_openapi(&scan)),
            &format!("{domain}-openapi.json"),
        ),
        "postman" => attachment(
            Response::json(200, build_postman(&scan)),
            &format!("{domain}-postman.json"),
        ),
        _ => Response::json(400, json!({ "error": FORMATS })),
    }
}

fn read_full(store: &Store, id: &str) -> Option<Value> {
    let mut scan = jsscan_store::read_scan::get_scan_full_json(store, id)
        .ok()
        .flatten()?;
    omit_empty_arrays(&mut scan);
    Some(scan)
}

fn query(request: &Request, name: &str) -> Option<String> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
}

fn array<'a>(scan: &'a Value, key: &str) -> &'a [Value] {
    scan.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn names(scan: &Value) -> Vec<String> {
    array(scan, "names")
        .iter()
        .map(|name| text(name, "name"))
        .filter(|name| !name.is_empty())
        .collect()
}

fn hosts(scan: &Value) -> &[Value] {
    array(scan, "hosts")
}

fn urls(scan: &Value) -> &[Value] {
    array(scan, "urls")
}

fn params(scan: &Value) -> &[Value] {
    array(scan, "params")
}

fn secrets(scan: &Value) -> &[Value] {
    array(scan, "secrets")
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn integer(value: &Value, key: &str) -> i64 {
    value.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn number(value: &Value, key: &str) -> String {
    match value.get(key).and_then(Value::as_f64) {
        Some(number) => format!("{number:.2}"),
        None => "0.00".to_string(),
    }
}

fn text_lines(lines: Vec<String>, filename: &str) -> Response {
    let mut body = String::new();
    for line in lines {
        body.push_str(&line);
        body.push('\n');
    }
    attachment(Response::text(200, &body), filename)
}

fn attachment(mut response: Response, filename: &str) -> Response {
    // The filename is built from scan-controlled fields; a CR/LF would split the
    // response head and quotes would break the quoting. Headers cannot carry
    // either, so they are stripped rather than escaped.
    let safe: String = filename
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '"'))
        .collect();
    response.headers.push((
        "content-disposition",
        format!("attachment; filename=\"{safe}\""),
    ));
    response
}

pub(crate) fn verified_routes(scan: &Value) -> Vec<Value> {
    urls(scan)
        .iter()
        .filter(|url| {
            url["kind"] == "route" && url["out_of_scope"] != true && url["unverified"] != true
        })
        .cloned()
        .map(|mut url| {
            let method = text(&url, "method");
            let method = if method.trim().is_empty() {
                "GET".to_string()
            } else {
                method.trim().to_uppercase()
            };
            url["method"] = Value::String(method);
            url
        })
        .collect()
}

// ── OpenAPI ────────────────────────────────────────────────────────────────────

#[allow(clippy::expect_used)]
fn build_openapi(scan: &Value) -> Value {
    let domain = text(scan, "domain");
    let mut paths: Map<String, Value> = Map::new();

    for route in verified_routes(scan) {
        let raw = text(&route, "url");
        if !raw.starts_with("http://") && !raw.starts_with("https://") {
            continue;
        }
        let (path, params) = openapi_path(&raw);
        if path.is_empty() {
            continue;
        }
        let item = paths
            .entry(path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let method = text(&route, "method").to_lowercase();
        if item.get(&method).is_some() {
            continue;
        }
        let parameters: Vec<Value> = params
            .iter()
            .map(|name| openapi_param(name, "path"))
            .collect();
        item[&method] = json!({
            "operationId": format!("{}{}", text(&route, "method"), path),
            "tags": [text(&route, "host")],
            "parameters": parameters,
        });
    }

    for param in params_slice(scan) {
        let endpoint = text(param, "endpoint");
        if endpoint.is_empty() {
            continue;
        }
        let path = path_of(&endpoint);
        if path.is_empty() {
            continue;
        }
        let method = text(param, "http_method").trim().to_lowercase();
        let method = if method.is_empty() {
            "get".to_string()
        } else {
            method
        };

        let item = paths
            .entry(path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if item.get(&method).is_none() {
            item[&method] = json!({
                "operationId": format!("{}{}", method, path),
                "tags": [text(param, "host")],
                "parameters": [],
            });
        }
        let operation = item
            .get_mut(&method)
            .and_then(Value::as_object_mut)
            .expect("just inserted");

        match text(param, "param_type").as_str() {
            "query" => append_param(
                operation,
                openapi_param(&text(param, "param_name"), "query"),
            ),
            "path" => append_param(operation, openapi_param(&text(param, "param_name"), "path")),
            "body_json" | "graphql" => {
                operation.insert(
                    "requestBody".into(),
                    json!({
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": shape_to_schema(&text(param, "body_shape"))
                            }
                        }
                    }),
                );
            }
            _ => {}
        }
        let (_, template) = openapi_path(&path);
        if !template.is_empty() {
            append_param(operation, openapi_param("id", "path"));
        }
    }

    json!({
        "openapi": "3.0.3",
        "info": {
            "title": format!("JS Scanner export — {domain}"),
            "version": "1",
        },
        "servers": [{"url": format!("https://{domain}")}],
        "paths": Value::Object(paths),
    })
}

fn params_slice(scan: &Value) -> &[Value] {
    params(scan)
}

fn append_param(operation: &mut Map<String, Value>, parameter: Value) {
    let entry = operation
        .entry("parameters")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(list) = entry.as_array_mut() {
        list.push(parameter);
    }
}

fn openapi_param(name: &str, location: &str) -> Value {
    json!({
        "name": name,
        "in": location,
        "required": true,
        "schema": {"type": "string"},
    })
}

fn path_of(raw: &str) -> String {
    match raw.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(index) => rest[index..]
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_string(),
            None => String::new(),
        },
        None => raw.split(['?', '#']).next().unwrap_or("").to_string(),
    }
}

fn openapi_path(raw: &str) -> (String, Vec<String>) {
    let path = path_of(raw);
    if path.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut params = Vec::new();
    let mut out = String::new();
    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        }
        if let Some(name) = colon_param(segment) {
            params.push(name.clone());
            out.push_str(&format!("/{{{name}}}"));
        } else if segment == "{}" {
            params.push("id".to_string());
            out.push_str("/{id}");
        } else {
            out.push('/');
            out.push_str(segment);
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    (out, params)
}

fn colon_param(segment: &str) -> Option<String> {
    let rest = segment.strip_prefix(':')?;
    let mut chars = rest.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some(rest.to_string())
}

fn shape_to_schema(shape: &str) -> Value {
    let mut properties = Map::new();
    if shape.starts_with('{') {
        parse_shape(shape, &mut properties);
    }
    json!({"type": "object", "properties": properties})
}

/// Recurse a `{key,key,...}` / `{key:{...}}` tree into JSON-schema properties.
fn parse_shape(shape: &str, properties: &mut Map<String, Value>) -> bool {
    let trimmed = shape.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return false;
    }
    let body = &trimmed[1..trimmed.len() - 1];
    let bytes = body.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let start = index;
        while index < bytes.len()
            && bytes[index] != b':'
            && bytes[index] != b','
            && bytes[index] != b'{'
        {
            index += 1;
        }
        let key = body[start..index].trim().to_string();
        if key.is_empty() {
            index += 1;
            continue;
        }
        if index < bytes.len() && bytes[index] == b':' {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'{' {
            let sub_start = index;
            let mut depth = 0;
            while index < bytes.len() {
                match bytes[index] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                index += 1;
                if depth == 0 {
                    break;
                }
            }
            let mut nested = Map::new();
            parse_shape(&body[sub_start..index], &mut nested);
            properties.insert(key, json!({"type": "object", "properties": nested}));
        } else {
            properties.insert(key, json!({"type": "string"}));
        }
        while index < bytes.len() && bytes[index] != b',' {
            index += 1;
        }
        index += 1;
    }
    true
}

// ── Postman ────────────────────────────────────────────────────────────────────

fn build_postman(scan: &Value) -> Value {
    let domain = text(scan, "domain");
    let mut folders: Vec<Value> = Vec::new();
    let mut order: Vec<String> = Vec::new();

    let add = |host: &str,
               method: &str,
               raw: &str,
               body: &str,
               folders: &mut Vec<Value>,
               order: &mut Vec<String>| {
        if raw.is_empty() || !raw.starts_with("http") {
            return;
        }
        let position = match order.iter().position(|known| known == host) {
            Some(position) => position,
            None => {
                folders.push(json!({"name": host, "item": []}));
                order.push(host.to_string());
                folders.len() - 1
            }
        };
        let mut request = json!({
            "method": method,
            "header": [],
            "url": postman_url(raw),
        });
        if !body.is_empty() {
            request["body"] = json!({
                "mode": "raw",
                "raw": body,
                "options": {"raw": {"language": "json"}},
            });
        }
        let item = json!({"name": raw, "request": request});
        if let Some(items) = folders[position]["item"].as_array_mut() {
            items.push(item);
        }
    };

    for route in verified_routes(scan) {
        add(
            &text(&route, "host"),
            &text(&route, "method"),
            &text(&route, "url"),
            "",
            &mut folders,
            &mut order,
        );
    }
    for param in params_slice(scan) {
        let method = text(param, "http_method");
        let endpoint = text(param, "endpoint");
        if method.is_empty() || endpoint.is_empty() || !endpoint.starts_with("http") {
            continue;
        }
        let body = match text(param, "param_type").as_str() {
            "body_json" => shape_body_placeholder(&text(param, "body_shape")),
            "graphql" => "{\"query\":\"\",\"variables\":{}}".to_string(),
            _ => String::new(),
        };
        add(
            &text(param, "host"),
            &method.to_uppercase(),
            &endpoint,
            &body,
            &mut folders,
            &mut order,
        );
    }

    json!({
        "info": {
            "name": format!("JS Scanner — {domain}"),
            "_postman_id": format!("jsscan-{}", text(scan, "id")),
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": folders,
    })
}

fn shape_body_placeholder(shape: &str) -> String {
    let mut properties = Map::new();
    parse_shape(shape, &mut properties);
    Value::Object(shape_stubs(&properties)).to_string()
}

fn shape_stubs(properties: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (key, value) in properties {
        if let Some(nested) = value.get("properties").and_then(Value::as_object) {
            out.insert(key.clone(), Value::Object(shape_stubs(nested)));
        } else {
            out.insert(key.clone(), Value::String(String::new()));
        }
    }
    out
}

fn postman_url(raw: &str) -> Value {
    let (_, rest) = match raw.split_once("://") {
        Some(parts) => parts,
        None => return json!({"raw": raw}),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return json!({"raw": raw});
    }
    let path = path_of(raw);
    let segments: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    json!({
        "raw": raw,
        "host": authority.split('.').collect::<Vec<_>>(),
        "path": segments,
    })
}

/// Emit an array field only when it has rows, matching Go's `omitempty` on the row arrays.
pub fn omit_empty_arrays(scan: &mut Value) {
    let Some(object) = scan.as_object_mut() else {
        return;
    };
    for key in [
        "names",
        "hosts",
        "urls",
        "secrets",
        "params",
        "nuclei_results",
    ] {
        if object
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            object.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shape_parser_builds_nested_schemas() {
        let schema = shape_to_schema("{orderId,profile:{name,email}}");
        assert_eq!(schema["properties"]["orderId"]["type"], "string");
        assert_eq!(
            schema["properties"]["profile"]["properties"]["email"]["type"],
            "string"
        );
    }

    #[test]
    fn route_templates_keep_their_parameters() {
        let (path, params) = openapi_path("https://a.test/users/:id/orders/{}");
        assert_eq!(path, "/users/{id}/orders/{id}");
        assert_eq!(params, vec!["id", "id"]);
    }

    #[test]
    fn a_postman_url_splits_host_and_path() {
        let url = postman_url("https://api.a.test/v1/users");
        assert_eq!(url["host"], json!(["api", "a", "test"]));
        assert_eq!(url["path"], json!(["v1", "users"]));
    }
}
