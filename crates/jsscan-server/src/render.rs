//! `POST /api/scans/{id}/render` — build the DOM a browser would build, for a few hosts.
//!
//! Ported from `handleRender`. Out of process by design: a headless browser runs the
//! target's own code and fetches the subresources that code asks for, so it cannot be given
//! the crawl's netguard dialer. It is handed a pinned address instead, and it runs only when
//! an operator asks — never as part of a scan.
//!
//! The fragment canary is the only "active" part: two inert tokens are appended to the URL's
//! fragment (never sent to the server) and the DOM is checked for the same context under
//! both. A single hit is a warning, never a row — a churning page must not manufacture a
//! flow.

use std::time::Duration;

use jsscan_core::model::{FindingRow, HostRow, UrlRow};
use jsscan_store::Store;
use serde_json::{json, Value};

use crate::{Request, Response};

/// Bounds one render action. The browser fetches the target's own subresources at a rate the
/// crawl's limiter never sees.
const MAX_RENDER_HOSTS: usize = 10;
/// The fragment feed costs two extra renders per host.
const MAX_CANARY_HOSTS: usize = 5;

pub fn handler(store: &Store, request: &Request, id: &str) -> Response {
    let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
        Ok(Some(shell)) => shell,
        Ok(None) => return crate::scan_not_found(),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };

    let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));
    let wanted: Vec<String> = body["hosts"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|entry| entry.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let canary = body["canary"].as_bool().unwrap_or(false);

    let browser = match jsscan_render::find() {
        Ok(browser) => browser,
        Err(error) => {
            let mut warnings = warnings(&shell);
            warnings.push(format!("render: {error}"));
            let _ = store.set_warnings(id, Some(&warnings));
            return Response::json(
                200,
                json!({ "browser": "missing", "error": error.to_string() }),
            );
        }
    };

    // The scan's session cookies ride along so the render sees the authenticated
    // DOM the crawl saw; the store hands back name=value pairs.
    let auth_cookies = jsscan_store::auth_cookies(store, id).unwrap_or_default();

    let hosts = match jsscan_store::load_hosts(store, id) {
        Ok(rows) => rows,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let targets = render_targets(&hosts, &wanted, MAX_RENDER_HOSTS);

    let mut outcomes = Vec::new();
    let mut canary_rows: Vec<FindingRow> = Vec::new();
    let mut collected_warnings: Vec<String> = Vec::new();
    let canary_hosts = if canary {
        targets.len().min(MAX_CANARY_HOSTS)
    } else {
        0
    };
    if canary && targets.len() > MAX_CANARY_HOSTS {
        collected_warnings.push(format!(
            "render: canary feed capped at {MAX_CANARY_HOSTS} of {} host(s)",
            targets.len()
        ));
    }

    let writer = jsscan_store::BatchWriter::new(store.clone(), id, 0, Duration::ZERO);

    for (index, host) in targets.iter().enumerate() {
        let page_url = format!("https://{host}/");
        let addresses = match jsscan_net::netguard::resolve_public(host) {
            Ok(addresses) if !addresses.is_empty() => addresses,
            Ok(_) => {
                outcomes.push(json!({ "host": host, "links": 0, "error": "no address" }));
                continue;
            }
            Err(error) => {
                outcomes.push(json!({
                    "host": host,
                    "links": 0,
                    "error": error.to_string(),
                }));
                continue;
            }
        };
        let pin = addresses[0].to_string();

        let dom = match jsscan_render::render(
            &browser,
            &page_url,
            &pin,
            &auth_cookies,
            jsscan_render::DEFAULT_TIMEOUT,
        ) {
            Ok(dom) => dom,
            Err(error) => {
                outcomes.push(json!({
                    "host": host,
                    "links": 0,
                    "error": error.to_string(),
                }));
                continue;
            }
        };

        if canary && index < canary_hosts {
            canary_feed(
                &browser,
                host,
                &page_url,
                &pin,
                &auth_cookies,
                &dom,
                &mut canary_rows,
                &mut collected_warnings,
            );
        }

        let fetched = jsscan_crawl::fetch::Fetched {
            status: 200,
            headers: jsscan_crawl::http1::Head {
                status: 200,
                headers: vec![("content-type".to_string(), "text/html".to_string())],
            },
            body: dom.clone().into_bytes(),
            body_hash: String::new(),
        };
        let discovered = jsscan_crawl::discover(&page_url, &fetched, &[], 0);
        let mut stored = 0usize;
        for (url, _depth, _priority) in discovered {
            let host = url
                .split_once("://")
                .map(|(_, rest)| rest.split('/').next().unwrap_or("").to_string())
                .unwrap_or_default();
            let kind = if url.split('?').next().unwrap_or("").ends_with(".js") {
                "js"
            } else {
                "page"
            };
            let row = UrlRow {
                host,
                url,
                kind: kind.to_string(),
                source: "render".to_string(),
                ..UrlRow::default()
            };
            if writer.add_url(row).is_ok() {
                stored += 1;
            }
        }
        outcomes.push(json!({ "host": host, "links": stored }));
    }
    let _ = writer.flush();

    if !canary_rows.is_empty() {
        let findings = jsscan_store::BatchWriter::new(store.clone(), id, 0, Duration::ZERO);
        for row in &canary_rows {
            let _ = findings.add_finding(row.clone());
        }
        if let Err(error) = findings.flush() {
            collected_warnings.push(format!("render: canary flow rows not stored: {error}"));
        }
    }

    if !collected_warnings.is_empty() {
        let mut existing = warnings(&shell);
        existing.extend(collected_warnings.iter().cloned());
        let _ = store.set_warnings(id, Some(&existing));
    }

    let stored: usize = outcomes
        .iter()
        .filter_map(|outcome| outcome["links"].as_u64())
        .map(|links| links as usize)
        .sum();
    Response::json(
        200,
        json!({
            "browser": browser,
            "hosts": targets.len(),
            "stored": stored,
            "canary": canary,
            "flows": canary_rows.len(),
            "outcomes": outcomes,
            "warnings": collected_warnings,
        }),
    )
}

/// Only hosts the scan holds and holds in scope, in the caller's order, capped.
fn render_targets(hosts: &[HostRow], wanted: &[String], limit: usize) -> Vec<String> {
    let in_scope: std::collections::HashSet<String> = hosts
        .iter()
        .filter(|host| host.status == "alive" && !host.out_of_scope)
        .map(|host| host.host.to_lowercase())
        .collect();

    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut add = |host: &str| {
        let host = host.trim().to_lowercase();
        if host.is_empty() || out.len() >= limit || !in_scope.contains(&host) {
            return;
        }
        if seen.insert(host.clone()) {
            out.push(host);
        }
    };

    if !wanted.is_empty() {
        for host in wanted {
            add(host);
        }
        return out;
    }
    let mut sorted: Vec<&HostRow> = hosts.iter().collect();
    sorted.sort_by(|left, right| left.host.cmp(&right.host));
    for host in sorted {
        add(&host.host);
    }
    out
}

fn warnings(shell: &Value) -> Vec<String> {
    shell
        .get("warnings")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Two distinct inert tokens into the URL fragment; the same structural context must appear
/// under both before a row is recorded.
#[allow(clippy::too_many_arguments)]
fn canary_feed(
    browser: &str,
    host: &str,
    page_url: &str,
    pin: &str,
    auth_cookies: &[String],
    baseline: &str,
    rows: &mut Vec<FindingRow>,
    warnings: &mut Vec<String>,
) {
    let canary_a = jsscan_render::new_canary();
    if baseline.contains(&canary_a) {
        warnings.push(format!(
            "{host}: the generated canary already occurs in the baseline DOM; fragment feed skipped"
        ));
        return;
    }
    let fed_a = format!("{page_url}#jsscan={canary_a}");
    let dom_a = match jsscan_render::render(
        browser,
        &fed_a,
        pin,
        auth_cookies,
        jsscan_render::DEFAULT_TIMEOUT,
    ) {
        Ok(dom) => dom,
        Err(error) => {
            warnings.push(format!("{host}: canary feed A failed: {error}"));
            return;
        }
    };
    let hits_a = jsscan_render::find_canary(&dom_a, &canary_a);
    if hits_a.is_empty() {
        return;
    }

    let canary_b = jsscan_render::new_canary();
    let fed_b = format!("{page_url}#jsscan={canary_b}");
    let dom_b = match jsscan_render::render(
        browser,
        &fed_b,
        pin,
        auth_cookies,
        jsscan_render::DEFAULT_TIMEOUT,
    ) {
        Ok(dom) => dom,
        Err(error) => {
            warnings.push(format!("{host}: canary feed B failed: {error}"));
            return;
        }
    };
    let hits_b = jsscan_render::find_canary(&dom_b, &canary_b);
    if hits_b.is_empty() {
        warnings.push(format!(
            "{host}: a fragment canary reached the DOM once but was not reproduced; not stored"
        ));
        return;
    }

    let contexts_b: std::collections::HashSet<&str> =
        hits_b.iter().map(|hit| hit.context.as_str()).collect();
    let mut seen = std::collections::HashSet::new();
    let mut stored = 0usize;
    for hit in &hits_a {
        if !contexts_b.contains(hit.context.as_str()) || !seen.insert(hit.context.clone()) {
            continue;
        }
        let (severity, score) = match hit.context.as_str() {
            "template" | "template content" | "textarea" | "script body" | "style body" => {
                ("info", 5)
            }
            _ => ("low", 20),
        };
        rows.push(FindingRow {
            kind: "dom_flow".into(),
            severity: severity.into(),
            score,
            host: host.into(),
            url: page_url.into(),
            param: String::new(),
            evidence: hit.snippet.clone(),
            detail: format!(
                "A location.hash fragment canary was reproduced in {} under two distinct tokens. Client-side data reached the DOM; this is not an execution claim.",
                hit.context
            ),
        });
        stored += 1;
    }
    if stored == 0 {
        warnings.push(format!(
            "{host}: canary occurrences did not reproduce in the same context"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(name: &str, status: &str, out_of_scope: bool) -> HostRow {
        HostRow {
            host: name.into(),
            status: status.into(),
            out_of_scope,
            ..HostRow::default()
        }
    }

    #[test]
    fn only_alive_in_scope_hosts_are_rendered() {
        let hosts = vec![
            host("b.test", "alive", false),
            host("a.test", "alive", false),
            host("dead.test", "dead", false),
            host("out.test", "alive", true),
        ];
        assert_eq!(
            render_targets(&hosts, &[], 10),
            vec!["a.test", "b.test"],
            "sorted by name, dead and out-of-scope excluded"
        );
        assert_eq!(
            render_targets(&hosts, &["dead.test".into(), "a.test".into()], 10),
            vec!["a.test"],
            "a host the scan does not hold in scope is refused, not fetched"
        );
        assert_eq!(render_targets(&hosts, &[], 1), vec!["a.test"]);
    }
}
