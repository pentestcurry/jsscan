//! `POST /api/scans/{id}/evidence/collect` — ask the independent sources about the scan.
//!
//! Ported from `handleCollectEvidence`. Synchronous: the dashboard shows its spinner and the
//! rows are persisted before the response. No crawl is sent — OpenAPI discovery is a
//! bounded set of GETs per candidate host, and the archive sources are passive.
//!
//! The target's credentials go only to the target. Public sources keep a clean client, so a
//! scan's cookie or bearer token never leaves for a third party.

use jsscan_evidence::fetch::{collect, CollectOptions};
use jsscan_net::client::{profile, Stage};
use jsscan_store::Store;
use serde_json::{json, Value};

use crate::{Request, Response};

const ALLOWED: &[&str] = &[
    "openapi",
    "wayback",
    "certspotter",
    "rapiddns",
    "urlscan",
    "commoncrawl",
    "archived-bundles",
];
const DEFAULT_MAX_HOSTS: usize = 25;
const MAX_HOSTS: i64 = 50;
const DEFAULT_WAYBACK_LIMIT: i64 = 200;
const MAX_WAYBACK_LIMIT: i64 = 1000;
const DEFAULT_DELAY_MS: i64 = 3000;
const MAX_DELAY_MS: i64 = 60_000;

pub fn handler(store: &Store, request: &Request, id: &str) -> Response {
    let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
        Ok(Some(shell)) => shell,
        Ok(None) => return crate::scan_not_found(),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));

    let mut sources = match normalize_sources(&body) {
        Ok(sources) => sources,
        Err(message) => return Response::json(400, json!({ "error": message })),
    };
    // The scan option is the operator's archive switch: the archive pass is off unless the
    // scan was created with archived_bundles=true or the source was named explicitly.
    if shell["options"]["archived_bundles"]
        .as_bool()
        .unwrap_or(false)
        && !sources.iter().any(|source| source == "archived-bundles")
    {
        sources.push("archived-bundles".to_string());
    }

    let max_hosts = match body["max_hosts"].as_i64() {
        Some(value) if value > 0 => value.min(MAX_HOSTS) as usize,
        _ => DEFAULT_MAX_HOSTS,
    };
    let hosts = match jsscan_store::load_hosts(store, id) {
        Ok(hosts) => hosts,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let excluded: Vec<String> = shell["excluded"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|value| value.as_str())
                .map(|host| host.trim().to_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let requested: Vec<String> = body["hosts"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let openapi_hosts = select_hosts(&hosts, &excluded, &requested, max_hosts);
    let public_hosts = select_hosts(&hosts, &excluded, &requested, max_hosts.min(12));
    let (target_sources, public_sources) = split_sources(&sources);
    if openapi_hosts.is_empty() && public_hosts.is_empty() && !has_domain_source(&public_sources) {
        // Record the attempt: the tab must not keep asking the operator to press Collect
        // when the sources have no responding host to work with.
        let _ = jsscan_store::record_evidence_run(store, id, &sources, 0, 0);
        return Response::json(
            400,
            json!({ "error": "no responding in-scope hosts are available for evidence collection" }),
        );
    }

    let bearer = body["bearer_token"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    let configured = shell["options"]["auth_config"]["bearer_token"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    let token = if bearer.is_empty() {
        configured
    } else {
        bearer.clone()
    };
    let use_auth = body["use_auth"].as_bool().unwrap_or(false) || !bearer.is_empty();
    if use_auth && token.is_empty() {
        return Response::json(
            400,
            json!({ "error": "scan has no auth_config and no bearer_token was supplied" }),
        );
    }

    let wayback_limit = body["wayback_limit"].as_i64().unwrap_or(0);
    let wayback_limit = if wayback_limit <= 0 {
        DEFAULT_WAYBACK_LIMIT
    } else {
        wayback_limit.min(MAX_WAYBACK_LIMIT)
    };
    let delay_ms = body["wayback_delay_ms"].as_i64().unwrap_or(0);
    let delay_ms = if delay_ms <= 0 {
        DEFAULT_DELAY_MS
    } else {
        delay_ms.min(MAX_DELAY_MS)
    };
    let options = CollectOptions {
        domain: shell["domain"].as_str().unwrap_or("").to_string(),
        hosts: Vec::new(),
        wayback_limit: wayback_limit as usize,
        wayback_delay: std::time::Duration::from_millis(delay_ms as u64),
    };

    let session_profile = profile(Stage::Verify, 1);
    let mut session = jsscan_crawl::Session::new();
    let mut collected_rows = Vec::new();
    let mut warnings = Vec::new();

    if !target_sources.is_empty() {
        if openapi_hosts.is_empty() {
            warnings.push("openapi: no responding in-scope hosts".to_string());
        } else {
            let mut target_options = options.clone();
            target_options.hosts = openapi_hosts.clone();
            let mut headers: Vec<(String, String)> = Vec::new();
            if use_auth && !token.is_empty() {
                headers.push(("authorization".to_string(), format!("Bearer {token}")));
            }
            let mut get = |url: &str, extra: &[(String, String)]| {
                let mut all = headers.clone();
                all.extend(extra.iter().cloned());
                fetch(&mut session, &session_profile, url, &all)
            };
            let mut found = collect(&target_sources, &target_options, &mut get);
            collected_rows.append(&mut found.rows);
            warnings.append(&mut found.warnings);
        }
    }
    if !public_sources.is_empty() {
        let mut public_options = options.clone();
        public_options.hosts = public_hosts.clone();
        let mut get = |url: &str, extra: &[(String, String)]| {
            fetch(&mut session, &session_profile, url, extra)
        };
        let mut found = collect(&public_sources, &public_options, &mut get);
        collected_rows.append(&mut found.rows);
        warnings.append(&mut found.warnings);
    }

    let stamp = jsscan_core::timeutil::now_rfc3339_nano();
    let rows: Vec<jsscan_store::write::EvidenceRow> = collected_rows
        .iter()
        .map(|row| jsscan_store::write::EvidenceRow {
            source: row.source.clone(),
            host: row.host.clone(),
            kind: row.kind.clone(),
            url: row.url.clone(),
            path: row.path.clone(),
            method: row.method.clone(),
            status_code: i64::from(row.status_code),
            title: row.title.clone(),
            detail: row.detail.clone(),
            note: row.note.clone(),
            fetched_at: stamp.clone(),
        })
        .collect();

    if let Err(error) = jsscan_store::insert_evidence(store, id, &rows) {
        return Response::json(500, json!({ "error": error.to_string() }));
    }
    let union: Vec<String> = {
        let mut all = openapi_hosts.clone();
        for host in &public_hosts {
            if !all.contains(host) {
                all.push(host.clone());
            }
        }
        all.sort();
        all
    };
    let _ = jsscan_store::record_evidence_run(
        store,
        id,
        &sources,
        rows.len() as i64,
        union.len() as i64,
    );

    let summary = jsscan_store::get_evidence_summary(store, id)
        .map(|summary| serde_json::to_value(summary).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    Response::json(
        200,
        json!({
            "scan_id": id,
            "sources": sources,
            "hosts": union,
            "openapi_hosts": openapi_hosts,
            "public_hosts": public_hosts,
            "auth_used": use_auth,
            "collected": rows.len(),
            "warnings": warnings,
            "summary": summary,
        }),
    )
}

/// One GET through the shared session. `None` on transport failure is already the error
/// signal the adapters turn into a warning; the body is capped by the session.
fn fetch(
    session: &mut jsscan_crawl::Session,
    profile: &jsscan_net::client::ClientProfile,
    url: &str,
    headers: &[(String, String)],
) -> Result<(u16, Vec<u8>), String> {
    let user_agent = "jsscan-evidence/1.0 (authorized security assessment)";
    match session.probe("GET", url, profile, user_agent, headers, &[]) {
        Ok(fetched) => Ok((fetched.status, fetched.body)),
        Err(error) => Err(error.to_string()),
    }
}

fn normalize_sources(body: &Value) -> Result<Vec<String>, String> {
    let raw: Vec<String> = body["sources"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(vec!["openapi".into(), "wayback".into()]);
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        let source = item.trim().to_lowercase();
        if source.is_empty() || !seen.insert(source.clone()) {
            continue;
        }
        if !ALLOWED.contains(&source.as_str()) {
            return Err(format!(
                "unknown evidence source {source:?} (allowed: openapi, wayback, certspotter, rapiddns, urlscan, commoncrawl, archived-bundles)"
            ));
        }
        out.push(source);
    }
    if out.is_empty() {
        return Ok(vec!["openapi".into(), "wayback".into()]);
    }
    Ok(out)
}

fn split_sources(sources: &[String]) -> (Vec<String>, Vec<String>) {
    let mut target = Vec::new();
    let mut public = Vec::new();
    for source in sources {
        if source == "openapi" {
            target.push(source.clone());
        } else {
            public.push(source.clone());
        }
    }
    (target, public)
}

fn has_domain_source(sources: &[String]) -> bool {
    sources.iter().any(|source| {
        matches!(
            source.as_str(),
            "certspotter" | "rapiddns" | "urlscan" | "commoncrawl" | "archived-bundles"
        )
    })
}

/// Only alive, responding, in-scope hosts the operator has not excluded.
fn select_hosts(
    hosts: &[jsscan_core::model::HostRow],
    excluded: &[String],
    requested: &[String],
    max: usize,
) -> Vec<String> {
    let available: std::collections::HashMap<String, &jsscan_core::model::HostRow> = hosts
        .iter()
        .filter(|host| {
            let name = host.host.trim().to_lowercase();
            !name.is_empty()
                && !host.out_of_scope
                && !excluded.contains(&name)
                && (host.status == "alive" || host.status == "alive_restricted")
                && host.code != 0
        })
        .map(|host| (host.host.trim().to_lowercase(), host))
        .collect();

    if !requested.is_empty() {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for raw in requested {
            let name = raw.trim().to_lowercase();
            if name.is_empty() || !available.contains_key(&name) || !seen.insert(name.clone()) {
                continue;
            }
            out.push(name);
        }
        out.truncate(max);
        return out;
    }

    let mut preferred: Vec<String> = Vec::new();
    let mut rest: Vec<String> = Vec::new();
    for (name, host) in available {
        if is_api_host(host) {
            preferred.push(name);
        } else {
            rest.push(name);
        }
    }
    preferred.sort();
    rest.sort();
    let mut out = if preferred.is_empty() {
        rest
    } else {
        preferred
    };
    out.truncate(max);
    out
}

fn is_api_host(host: &jsscan_core::model::HostRow) -> bool {
    let name = host.host.to_lowercase();
    const NEEDLES: &[&str] = &[
        "api",
        "swagger",
        "openapi",
        "graphql",
        "gateway",
        "docs",
        "developer",
        "portal",
        "mcp",
        "market-data",
        "orders",
        "callback",
        "service",
        "prices",
    ];
    if NEEDLES.iter().any(|needle| name.contains(needle)) {
        return true;
    }
    let location = host.location.to_lowercase();
    location.contains("swagger") || location.contains("api-docs") || location.contains("openapi")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_sources_are_named_with_the_allowed_list() {
        let error = normalize_sources(&json!({"sources": ["ct"]})).expect_err("refused");
        assert!(error.contains("unknown evidence source \"ct\""));
        assert!(error.contains("archived-bundles"));
        assert_eq!(
            normalize_sources(&json!({})).expect("default"),
            vec!["openapi".to_string(), "wayback".to_string()]
        );
    }

    #[test]
    fn openapi_is_the_only_target_source() {
        let (target, public) =
            split_sources(&["wayback".into(), "openapi".into(), "urlscan".into()]);
        assert_eq!(target, vec!["openapi".to_string()]);
        assert_eq!(public, vec!["wayback".to_string(), "urlscan".to_string()]);
    }
}
