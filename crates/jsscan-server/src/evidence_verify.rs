//! `POST /api/scans/{id}/evidence/verify` — re-ask the evidence rows the scan recorded.
//!
//! Ported from `handleVerifyEvidence`. The verifier never mutates: a POST/PUT/PATCH/DELETE
//! operation is probed with OPTIONS, never with its own verb. A row is only checked when
//! its host is one the scan holds and holds in scope — an evidence row from a public
//! archive can name a host the scan never admitted.
//!
//! The verdict rule is deliberately conservative: 2xx/3xx counts, 404/410 does not, and
//! 429 or 5xx is "could not ask" rather than "gone". A probe that never connected leaves
//! status 0 and the transport reason in the note.

use std::time::Duration;

use jsscan_net::client::{profile, Stage};
use jsscan_store::Store;
use serde_json::{json, Value};

use crate::{Request, Response};

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 50;
/// One request per second: an evidence list can be long, and the target is a third party.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);

struct Row {
    id: i64,
    host: String,
    kind: String,
    url: String,
    path: String,
    method: String,
    detail: String,
}

pub fn handler(store: &Store, request: &Request, id: &str) -> Response {
    let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
        Ok(Some(shell)) => shell,
        Ok(None) => return crate::scan_not_found(),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let body: Value = serde_json::from_slice(&request.body).unwrap_or_else(|_| json!({}));

    let bearer = body["bearer_token"].as_str().unwrap_or("").trim();
    let configured_bearer = shell["options"]["auth_config"]["bearer_token"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    let token = if bearer.is_empty() {
        configured_bearer.clone()
    } else {
        bearer.to_string()
    };
    let use_auth = body["use_auth"].as_bool().unwrap_or(false) || !bearer.is_empty();
    if use_auth && token.is_empty() {
        let form_login = !shell["options"]["auth_config"]["form_login"].is_null();
        if form_login {
            return Response::json(
                501,
                json!({ "error": "form-login auth is not ported; supply bearer_token" }),
            );
        }
        return Response::json(
            400,
            json!({ "error": "scan has no auth_config and no bearer_token was supplied" }),
        );
    }

    let limit = body["limit"].as_i64().unwrap_or(0);
    let limit = if limit <= 0 {
        DEFAULT_LIMIT
    } else {
        limit.min(MAX_LIMIT)
    };

    let mut blocked: std::collections::HashSet<String> = shell["excluded"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|value| value.as_str())
                .map(|host| host.trim().to_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let mut known: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Ok(hosts) = jsscan_store::load_hosts(store, id) {
        for host in &hosts {
            let name = host.host.to_lowercase();
            if host.out_of_scope {
                blocked.insert(name);
                continue;
            }
            if host.status == "alive" || host.status == "alive_restricted" {
                known.insert(name);
            }
        }
    }

    let ids: Vec<i64> = body["ids"]
        .as_array()
        .map(|list| list.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    let rows = match select_rows(store, id, &ids, limit) {
        Ok(rows) => rows,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };

    let global_security = global_security(store, id);

    let mut session = jsscan_crawl::Session::new();
    let profile = profile(Stage::Verify, 1);
    let auth_header = if use_auth && !token.is_empty() {
        vec![("authorization".to_string(), format!("Bearer {token}"))]
    } else {
        Vec::new()
    };

    let mut checked = 0i64;
    let mut verified = 0i64;
    let mut rejected = 0i64;
    let mut skipped = 0i64;

    for row in &rows {
        let kind = row.kind.trim().to_lowercase();
        if kind != "path" && kind != "url" && kind != "page" {
            skipped += 1;
            continue;
        }
        let host = row.host.trim().to_lowercase();
        if host.is_empty() || !known.contains(&host) || blocked.contains(&host) {
            skipped += 1;
            continue;
        }
        if row.path.contains('{') || row.url.contains('{') {
            skipped += 1;
            continue;
        }
        let mut raw = row.url.trim().to_string();
        if raw.is_empty() && !row.path.is_empty() {
            raw = format!("https://{host}{}", row.path);
        }
        if raw.is_empty() {
            skipped += 1;
            continue;
        }

        let (probe_method, method_note) = probe_method(&row.method);
        std::thread::sleep(PROBE_INTERVAL);

        let mut headers = vec![
            (
                "accept".to_string(),
                "application/json,text/html;q=0.9,*/*;q=0.8".to_string(),
            ),
            ("user-agent".to_string(), EVIDENCE_UA.to_string()),
        ];
        headers.extend(auth_header.iter().cloned());
        let (status, note) =
            match session.probe(&probe_method, &raw, &profile, EVIDENCE_UA, &headers, &[]) {
                Ok(fetched) => (
                    i64::from(fetched.status),
                    format!("HTTP {}", fetched.status),
                ),
                Err(error) => (0, error.to_string()),
            };

        let mut ok = (200..500).contains(&status) && status != 404 && status != 410;
        if status == 429 || status >= 500 || status == 0 {
            ok = false;
        }
        let mut parts = Vec::new();
        if !method_note.is_empty() {
            parts.push(method_note);
        }
        if !note.is_empty() {
            parts.push(note);
        }
        if status == 429 {
            parts.push("rate limited; path may exist".to_string());
        }
        let security = if kind == "path" {
            let global = global_security
                .get(&host)
                .map(String::as_str)
                .unwrap_or("unknown");
            effective_security(&row.detail, global)
        } else {
            "unknown".to_string()
        };
        if security == "public" && (status == 401 || status == 403) {
            parts.push("spec marks operation public; probe returned auth-required".into());
        }
        if security == "auth" && !use_auth && (200..300).contains(&status) {
            parts.push("spec requires auth but unauthenticated probe returned 2xx".into());
        }
        let final_note = parts.join(" — ");

        if let Err(error) =
            jsscan_store::mark_evidence_verified(store, id, row.id, ok, status, &final_note)
        {
            return Response::json(500, json!({ "error": error.to_string() }));
        }
        checked += 1;
        if ok {
            verified += 1;
        } else {
            rejected += 1;
        }
    }

    let summary = jsscan_store::get_evidence_summary(store, id)
        .map(|summary| serde_json::to_value(summary).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    Response::json(
        200,
        json!({
            "scan_id": id,
            "auth_used": use_auth,
            "checked": checked,
            "verified": verified,
            "rejected": rejected,
            "skipped": skipped,
            "summary": summary,
        }),
    )
}

/// A fixed, honest identity: the target's logs should name this tool.
const EVIDENCE_UA: &str = "jsscan-evidence/1.0 (authorized security assessment)";

fn select_rows(
    store: &Store,
    scan_id: &str,
    ids: &[i64],
    limit: i64,
) -> rusqlite::Result<Vec<Row>> {
    let db = store.read_db();
    let mut out = Vec::new();
    if ids.is_empty() {
        let mut statement = db.prepare(
            "SELECT id, host, kind, url, path, method, detail FROM scan_evidence
             WHERE scan_id=?1 AND verified IS NULL ORDER BY id LIMIT ?2",
        )?;
        let rows = statement.query_map(rusqlite::params![scan_id, limit], map_row)?;
        for row in rows {
            out.push(row?);
        }
        return Ok(out);
    }

    let mut statement = db.prepare(
        "SELECT id, host, kind, url, path, method, detail FROM scan_evidence
         WHERE scan_id=?1 ORDER BY id LIMIT 1000",
    )?;
    let rows = statement.query_map([scan_id], map_row)?;
    for row in rows {
        let row = row?;
        if ids.contains(&row.id) {
            out.push(row);
        }
    }
    out.truncate(limit as usize);
    Ok(out)
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: row.get(0)?,
        host: row.get(1)?,
        kind: row.get(2)?,
        url: row.get(3)?,
        path: row.get(4)?,
        method: row.get(5)?,
        detail: row.get(6)?,
    })
}

/// Keeps the verifier non-mutating: an operation's own verb is never replayed.
fn probe_method(method: &str) -> (String, String) {
    match method.trim().to_uppercase().as_str() {
        "" | "GET" => ("GET".into(), String::new()),
        "HEAD" => ("HEAD".into(), String::new()),
        "OPTIONS" => ("OPTIONS".into(), String::new()),
        other => (
            "OPTIONS".into(),
            format!("{other} operation; OPTIONS probe"),
        ),
    }
}

fn global_security(store: &Store, scan_id: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let db = store.read_db();
    let Ok(mut statement) = db.prepare(
        "SELECT host, detail FROM scan_evidence WHERE scan_id=?1 AND kind='spec' ORDER BY id LIMIT 10",
    ) else {
        return out;
    };
    let Ok(rows) = statement.query_map([scan_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    }) else {
        return out;
    };
    for row in rows.flatten() {
        out.insert(row.0.trim().to_lowercase(), document_security_state(&row.1));
    }
    out
}

/// The document's `security` key: absent reads `unknown`, an empty array reads `public`.
fn document_security_state(detail: &str) -> String {
    if detail.trim().is_empty() {
        return "unknown".into();
    }
    let Ok(document) = serde_json::from_str::<Value>(detail) else {
        return "unknown".into();
    };
    match document.get("security") {
        None => "unknown".into(),
        Some(security) => classify_security(security),
    }
}

/// The operation's own key, or `unknown` so the document-level requirement applies.
fn operation_security_state(detail: &str) -> String {
    if detail.trim().is_empty() {
        return "unknown".into();
    }
    let Ok(document) = serde_json::from_str::<Value>(detail) else {
        return "unknown".into();
    };
    match document.get("security") {
        None => "unknown".into(),
        Some(security) => classify_security(security),
    }
}

fn effective_security(detail: &str, global: &str) -> String {
    let state = operation_security_state(detail);
    if state == "unknown" {
        global.to_string()
    } else {
        state
    }
}

/// An explicit null or empty array is public; anything else demands auth.
fn classify_security(security: &Value) -> String {
    match security {
        Value::Null => "public".into(),
        Value::Array(list) if list.is_empty() => "public".into(),
        _ => "auth".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_without_a_security_key_inherits_unknown() {
        assert_eq!(document_security_state(""), "unknown");
        assert_eq!(document_security_state("{}"), "unknown");
        assert_eq!(document_security_state(r#"{"security":[]}"#), "public");
        assert_eq!(document_security_state(r#"{"security":null}"#), "public");
        assert_eq!(
            document_security_state(r#"{"security":[{"bearer":[]}]}"#),
            "auth"
        );
    }

    #[test]
    fn an_absent_operation_key_falls_back_to_the_document() {
        assert_eq!(effective_security("{}", "auth"), "auth");
        assert_eq!(effective_security("{}", "unknown"), "unknown");
        assert_eq!(effective_security(r#"{"security":[]}"#, "auth"), "public");
        assert_eq!(
            effective_security(r#"{"security":[{"apiKey":[]}]}"#, "public"),
            "auth"
        );
    }

    #[test]
    fn a_mutating_operation_is_probed_with_options() {
        assert_eq!(probe_method("get"), ("GET".into(), String::new()));
        assert_eq!(
            probe_method("POST"),
            ("OPTIONS".into(), "POST operation; OPTIONS probe".into())
        );
    }
}
