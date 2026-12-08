//! Seed the stress rig's store with synthetic scans.
//!
//! Usage: `stress_seed <data-dir> [scan-id] [domain]`
//!
//! The stress suite needs scans that have data — URLs, params, secrets,
//! findings, nuclei results, auth-diff rows, evidence, names and hosts — so
//! every tab and every button has something real to render. A real scan cannot
//! be used: the live stage and the evidence verifier refuse loopback, and a
//! real target must not be scanned by a test.
//!
//! Nothing here reaches the network. This is the Rust replacement for the
//! deleted `harness/tests/stress/seed/main.go`.

use std::collections::BTreeMap;
use std::time::Duration;

use jsscan_core::model::{
    FindingRow, HostRow, NucleiResultRow, NucleiSummary, Options, ParamRow, SecretRow, Status,
    UrlRow,
};
use jsscan_store::hosts::save_live;
use jsscan_store::write::{
    insert_authdiff, insert_evidence, merge_names, save_nuclei, set_enum_summary, AuthDiffRow,
    EvidenceRow,
};
use jsscan_store::{save_crawl_summary, BatchWriter, Store};

fn row<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).expect("synthetic row matches the model")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: stress_seed <data-dir> [scan-id] [domain]");
        std::process::exit(2);
    }
    let dir = &args[1];
    let scan_id = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("stress0000000000000000000000000000");
    let domain = args.get(3).map(String::as_str).unwrap_or("fixture.test");

    std::fs::create_dir_all(dir).expect("data dir");
    let store = Store::open(std::path::Path::new(dir).join("scans.db")).expect("open store");
    let now = jsscan_core::timeutil::now_rfc3339_nano();

    let options: Options = row(serde_json::json!({
        "domain": domain,
        "live": true,
        "auto_crawl": true,
        "auth_diff": true,
        "sources": ["certspotter"],
        "tools": ["nuclei"],
        "unlimited": true,
        "ignore_robots": true,
    }));
    store.create_scan(scan_id, &options).expect("create scan");

    // -- the live check ------------------------------------------------------
    let hosts: Vec<HostRow> = vec![
        row(serde_json::json!({
            "host": domain, "status": "alive", "ips": ["127.0.0.1"], "code": 200,
            "elapsed_ms": 42, "content_length": 1024, "tech_hints": ["nginx"],
        })),
        row(serde_json::json!({
            "host": format!("api.{domain}"), "status": "alive", "ips": ["127.0.0.1"],
            "code": 200, "elapsed_ms": 31, "content_length": 512,
        })),
        row(serde_json::json!({
            "host": format!("old.{domain}"), "status": "dead", "elapsed_ms": 12,
            "reason": "no DNS record",
        })),
        row(serde_json::json!({
            "host": format!("uat.{domain}"), "status": "alive", "code": 200,
            "elapsed_ms": 20, "out_of_scope": true,
        })),
    ];
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    counts.insert("alive".to_string(), 3);
    counts.insert("dead".to_string(), 1);
    counts.insert("out_of_scope".to_string(), 1);
    save_live(&store, scan_id, &counts, &hosts).expect("save live");

    // -- the enumeration -----------------------------------------------------
    merge_names(
        &store,
        scan_id,
        &[
            (domain.to_string(), vec!["certspotter".to_string()]),
            (
                format!("api.{domain}"),
                vec!["certspotter".to_string(), "subfinder-json".to_string()],
            ),
            (format!("old.{domain}"), vec!["subfinder-json".to_string()]),
            (format!("uat.{domain}"), vec!["subfinder-json".to_string()]),
        ],
    )
    .expect("merge names");
    set_enum_summary(
        &store,
        scan_id,
        &serde_json::json!({
            "counts": {"total": 4, "confirmed": 1, "sole": 3},
            "source_counts": {"certspotter": 2, "subfinder-json": 4},
            "source_name_counts": {"certspotter": 2, "subfinder-json": 4},
            "source_sole_counts": {"certspotter": 1, "subfinder-json": 3},
            "source_durations": {"certspotter": 120, "subfinder-json": 800},
        }),
    )
    .expect("enum summary");

    // -- the crawl rows ------------------------------------------------------
    let writer = BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let urls: Vec<UrlRow> = vec![
        row(serde_json::json!({
            "host": domain, "url": format!("https://{domain}/"), "status_code": 200,
            "content_type": "text/html", "title": "Fixture App", "kind": "page",
            "source": "crawl", "body_hash": "h1",
        })),
        row(serde_json::json!({
            "host": domain, "url": format!("https://{domain}/app.js"), "status_code": 200,
            "content_type": "application/javascript", "kind": "js",
            "source": "crawl", "body_hash": "h2",
        })),
        row(serde_json::json!({
            "host": domain, "url": format!("https://{domain}/login"), "status_code": 200,
            "content_type": "text/html", "kind": "page", "source": "crawl", "body_hash": "h3",
        })),
        row(serde_json::json!({
            "host": domain, "url": format!("https://{domain}/missing-page"), "status_code": 200,
            "content_type": "text/html", "kind": "page", "source": "crawl", "body_hash": "h4",
        })),
        row(serde_json::json!({
            "host": format!("api.{domain}"), "url": format!("https://api.{domain}/api/v1/users/1"),
            "status_code": 200, "content_type": "application/json", "kind": "api",
            "source": "crawl", "method": "GET", "body_hash": "h5",
        })),
        row(serde_json::json!({
            "host": format!("api.{domain}"), "url": format!("https://api.{domain}/api/v1/users/{{id}}"),
            "status_code": 200, "kind": "api", "source": "route-candidate",
            "method": "GET", "unverified": true,
        })),
        row(serde_json::json!({
            "host": format!("api.{domain}"), "url": format!("https://api.{domain}/openapi.json"),
            "status_code": 200, "content_type": "application/json", "kind": "api",
            "source": "crawl", "body_hash": "h6",
        })),
        row(serde_json::json!({
            "host": format!("uat.{domain}"), "url": format!("https://uat.{domain}/"),
            "status_code": 200, "kind": "page", "source": "crawl",
            "out_of_scope": true, "body_hash": "h7",
        })),
    ];
    for url in urls {
        writer.add_url(url).expect("add url");
    }

    // -- the secrets ---------------------------------------------------------
    let secrets: Vec<SecretRow> = vec![
        row(serde_json::json!({
            "type": "google_api_key", "value": "AIzaSyD-1234567890abcdefghijklmnopqrstu",
            "source_url": format!("https://{domain}/app.js"), "line_number": 2,
            "severity": "high", "description": "Google API key", "entropy": 4.1,
            "confidence": "high", "ast_sink_type": "config",
        })),
        row(serde_json::json!({
            "type": "slack_token", "value": "xoxb-2345678901-2345678901-abcdefghijklmnop",
            "source_url": format!("https://{domain}/app.js"), "line_number": 3,
            "severity": "critical", "description": "Slack bot token", "confidence": "high",
        })),
        row(serde_json::json!({
            "type": "jwt",
            "value": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "source_url": format!("https://{domain}/app.js"), "line_number": 4,
            "severity": "medium", "description": "JWT", "confidence": "medium",
        })),
        row(serde_json::json!({
            "type": "password", "value": "%filtered% [masked]",
            "source_url": format!("https://{domain}/login"), "line_number": 7,
            "severity": "medium", "description": "Hardcoded password",
            "note": "the value was masked by the target",
        })),
    ];
    for secret in secrets {
        writer.add_secret(secret).expect("add secret");
    }

    // -- the parameters ------------------------------------------------------
    let params: Vec<ParamRow> = vec![
        row(serde_json::json!({
            "scan_id": scan_id, "host": format!("api.{domain}"), "param_name": "expand",
            "source_url": format!("https://api.{domain}/api/v1/users/1"),
            "param_type": "query", "http_method": "GET", "endpoint": "/api/v1/users/{id}",
        })),
        row(serde_json::json!({
            "scan_id": scan_id, "host": format!("api.{domain}"), "param_name": "profileId",
            "source_url": format!("https://api.{domain}/app.js"),
            "param_type": "body_json", "http_method": "POST", "endpoint": "/api/v1/profile",
        })),
        row(serde_json::json!({
            "scan_id": scan_id, "host": format!("api.{domain}"), "param_name": "orderId",
            "source_url": format!("https://api.{domain}/app.js"),
            "param_type": "path", "http_method": "GET", "endpoint": "/api/v1/orders/{orderId}",
        })),
        row(serde_json::json!({
            "scan_id": scan_id, "host": domain, "param_name": "q",
            "source_url": format!("https://{domain}/search"),
            "param_type": "query", "http_method": "GET", "endpoint": "/search",
        })),
    ];
    for param in params {
        writer.add_param(param).expect("add param");
    }

    // -- the findings --------------------------------------------------------
    let findings: Vec<FindingRow> = vec![
        row(serde_json::json!({
            "kind": "postmessage", "severity": "medium", "score": 60, "host": domain,
            "url": format!("https://{domain}/app.js"), "evidence": "postMessage(",
            "detail": "a postMessage handler without an origin check",
        })),
        row(serde_json::json!({
            "kind": "dom_sink", "severity": "low", "score": 30, "host": domain,
            "url": format!("https://{domain}/app.js"), "evidence": "innerHTML",
            "detail": "a DOM sink fed by a query parameter",
        })),
        row(serde_json::json!({
            "kind": "header", "severity": "low", "score": 20, "host": format!("api.{domain}"),
            "url": format!("https://api.{domain}/"), "evidence": "X-Powered-By",
            "detail": "the server names its stack",
        })),
    ];
    for finding in findings {
        writer.add_finding(finding).expect("add finding");
    }
    writer.flush().expect("flush rows");

    // -- the nuclei pass -----------------------------------------------------
    let nuclei: Vec<NucleiResultRow> = vec![
        row(serde_json::json!({
            "template_id": "misconfiguration/headers", "template": "headers", "type": "http",
            "host": format!("api.{domain}"), "matched_at": format!("https://api.{domain}/"),
            "matcher_name": "content-type", "severity": "info", "tags": ["misconfig"],
            "description": "the response names its stack", "timestamp": now,
        })),
        row(serde_json::json!({
            "template_id": "exposure/default-login", "template": "default-login",
            "type": "http", "host": domain, "matched_at": format!("https://{domain}/login"),
            "matcher_name": "login", "severity": "medium", "tags": ["default-login"],
            "description": "a default login page", "timestamp": now,
        })),
    ];
    let nuclei_summary: NucleiSummary = row(serde_json::json!({
        "count": 2,
        "severities": {"info": 1, "medium": 1},
        "tags": {"misconfig": 1, "default-login": 1},
    }));
    save_nuclei(&store, scan_id, &nuclei_summary, &nuclei).expect("save nuclei");

    // -- the auth diff -------------------------------------------------------
    let authdiff: Vec<AuthDiffRow> = vec![
        AuthDiffRow {
            host: format!("api.{domain}"),
            url: format!("https://api.{domain}/api/v1/users/1"),
            method: "GET".to_string(),
            auth_status: 200,
            unauth_status: 401,
            verdict: "ok".to_string(),
            second_id: "unauthenticated".to_string(),
            ..AuthDiffRow::default()
        },
        AuthDiffRow {
            host: format!("api.{domain}"),
            url: format!("https://api.{domain}/api/v1/orders"),
            method: "GET".to_string(),
            auth_status: 200,
            unauth_status: 200,
            verdict: "potential_bac".to_string(),
            note: "the endpoint answers an anonymous caller with the same body".to_string(),
            second_id: "unauthenticated".to_string(),
        },
    ];
    insert_authdiff(&store, scan_id, &authdiff).expect("authdiff");

    // -- the evidence --------------------------------------------------------
    let evidence: Vec<EvidenceRow> = vec![
        EvidenceRow {
            source: "openapi".to_string(),
            host: format!("api.{domain}"),
            kind: "spec".to_string(),
            url: format!("https://api.{domain}/openapi.json"),
            path: "/openapi.json".to_string(),
            method: "GET".to_string(),
            status_code: 200,
            title: "Fixture API".to_string(),
            detail: r#"{"openapi":"3.0.0","paths":{"/api/v1/users/{id}":{"get":{}}}}"#.to_string(),
            fetched_at: now.clone(),
            ..EvidenceRow::default()
        },
        EvidenceRow {
            source: "openapi".to_string(),
            host: format!("api.{domain}"),
            kind: "operation".to_string(),
            url: format!("https://api.{domain}/api/v1/users/{{id}}"),
            path: "/api/v1/users/{id}".to_string(),
            method: "GET".to_string(),
            status_code: 200,
            title: "Get a user".to_string(),
            detail: r#"{"summary":"Get a user"}"#.to_string(),
            fetched_at: now.clone(),
            ..EvidenceRow::default()
        },
    ];
    insert_evidence(&store, scan_id, &evidence).expect("evidence");

    // -- the crawl summary, then the terminal state --------------------------
    save_crawl_summary(&store, scan_id, "unlimited").expect("crawl summary");
    store.set_status(scan_id, Status::Done, "").expect("status");
    store
        .set_warnings(
            scan_id,
            Some(&[
                "stress: the enumeration source certspotter returned 2 names".to_string(),
            ]),
        )
        .expect("warnings");

    println!("{scan_id} {domain}");
}
