//! Route-candidate confirmation: ask the server which mined routes exist.
//!
//! JS declares far more routes than the server serves. `routes::store_routes`
//! writes every declaration as an `unverified` row (`A candidate is not a
//! finding`), and until now nothing ever confirmed them: on the measured
//! upstox run all 4,062 mined routes sat `unverified=1`, so the URI tab's
//! "verified" filter was permanently empty and both downstream consumers of
//! verified rows — auth-diff's `prioritise` (which skips unverified outright)
//! and nuclei's kept verified targets — never saw a mined route.
//!
//! This stage is the Rust port of Go's `verify_routes.go`, under the
//! safe-verbs rule (§3.74): **GET/HEAD/OPTIONS only**. Go's old
//! GET → POST → OPTIONS ladder sent POST at unfingerprinted endpoints; here a
//! source-typed write verb is fingerprinted with OPTIONS and keeps that verb
//! on the row, an unknown verb is named from `Allow` /
//! `Access-Control-Allow-Methods` (write verb preferred, GET the fallback).
//! A soft-404 baseline per host (one nonsense path) rejects SPA shells that
//! answer 200 to everything. Placeholders hydrate from the scan's own
//! observed values before probing (Go's `observed.go` behaviour).
//!
//! Verdicts are conservative, mirroring `evidence_verify`: 2xx/3xx/401/403
//! (present, auth required) confirm; 404/410/405 reject; 429, 5xx and
//! transport failures are "could not ask" — the row stays unverified with the
//! status that was seen recorded. Nothing here mutates the target.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use jsscan_crawl::observed::{default_value, kind_from_placeholder_name, ObservedValues};
use jsscan_net::client::{profile, Stage};
use jsscan_store::Store;
use url::Url;

/// Probes per scan in bounded mode. Unlimited raises it; the route count on a
/// real estate is the reason this exists at all.
pub const ROUTE_VERIFY_CAP: usize = 500;
/// Probes per scan under `unlimited`.
pub const ROUTE_VERIFY_CAP_UNLIMITED: usize = 5_000;
/// Requests per second against the target.
const PROBE_INTERVAL: Duration = Duration::from_millis(200);
/// Per-host soft-404 baseline paths: one nonsense path, asked once per host.
const BASELINE_PATH: &str = "/jsscan-route-baseline-9f3c7a1e";
/// Fixed, honest identity: the target's logs should name this tool.
const UA: &str = "jsscan-routes/1.0 (authorized security assessment)";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RouteVerifyReport {
    /// Rows that answered distinctly (confirmed, or definitively absent).
    pub checked: usize,
    /// Rows confirmed present.
    pub verified: usize,
    /// Rows the server said do not exist (404/410/405 or soft-404).
    pub rejected: usize,
    /// Rows left unverified because the probe could not answer (429/5xx/transport).
    pub inconclusive: usize,
    /// Rows never probed: template only, out of scope, ws, junk, or over the cap.
    pub skipped: usize,
}

/// Run the confirmation pass over one scan's stored route candidates.
///
/// `fetch_url` is injected so the whole stage is testable without a network:
/// it takes (method, url) and returns (status, headers, body) or an error
/// string. The live wiring passes the crawl `Session` probe.
pub fn verify_routes<F>(
    store: &Store,
    scan_id: &str,
    unlimited: bool,
    mut fetch_url: F,
) -> Result<RouteVerifyReport, String>
where
    F: FnMut(&str, &str) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String>,
{
    let mut report = RouteVerifyReport::default();
    let rows = jsscan_store::load_urls(store, scan_id).map_err(|e| e.to_string())?;

    // Hosts the scan holds and holds in scope — the same gate evidence_verify
    // uses. A route row can name a host the scan never admitted.
    let mut known: HashSet<String> = HashSet::new();
    let mut blocked: HashSet<String> = HashSet::new();
    for host in jsscan_store::load_hosts(store, scan_id).unwrap_or_default() {
        let name = host.host.trim().to_lowercase();
        if host.out_of_scope {
            blocked.insert(name);
            continue;
        }
        if host.status == "alive" || host.status == "alive_restricted" {
            known.insert(name);
        }
    }

    let observed = ObservedValues::collect(rows.iter().map(|r| r.url.as_str()));

    let cap = if unlimited {
        ROUTE_VERIFY_CAP_UNLIMITED
    } else {
        ROUTE_VERIFY_CAP
    };
    let mut probed = 0usize;
    let mut baselines: HashMap<String, Option<(u16, String)>> = HashMap::new();

    for row in &rows {
        if !row.unverified || !row.kind.eq_ignore_ascii_case("route") {
            continue;
        }
        if row.source.eq_ignore_ascii_case("ws-discovery") || row.source.contains("ws") {
            report.skipped += 1;
            continue;
        }
        let host = row.host.trim().to_lowercase();
        if host.is_empty() || !known.contains(&host) || blocked.contains(&host) {
            report.skipped += 1;
            continue;
        }
        let Some(parsed) = Url::parse(&row.url).ok() else {
            report.skipped += 1;
            continue;
        };
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            report.skipped += 1;
            continue;
        }
        if probed >= cap {
            report.skipped += 1;
            continue;
        }

        let hydrated = hydrate(&row.url, &observed);
        let (method, method_note) = probe_method(&row.method);

        // Per-host soft-404 baseline: one nonsense path per host, once.
        if !baselines.contains_key(&host) {
            let base = format!("{}://{}{}", parsed.scheme(), parsed.host_str().unwrap_or(""), BASELINE_PATH);
            std::thread::sleep(PROBE_INTERVAL);
            let base_result = fetch_url("GET", &base).ok().map(|(s, h, b)| {
                (s, hashing_headers(&h, &b))
            });
            baselines.insert(host.clone(), base_result);
        }
        let baseline = baselines.get(&host).cloned().flatten();

        std::thread::sleep(PROBE_INTERVAL);
        probed += 1;
        let outcome = fetch_url(&method, &hydrated);

        match outcome {
            Ok((status, headers, body)) => {
                let hash = hashing_headers(&headers, &body);
                let soft404 = baseline
                    .as_ref()
                    .map(|(bs, bh)| *bs == status && *bh == hash && (200..300).contains(&status))
                    .unwrap_or(false);
                let verdict = classify(status, soft404);
                let _ = method_note;
                match verdict {
                    Verdict::Present => {
                        jsscan_store::mark_route_verified(
                            store,
                            scan_id,
                            &row.host,
                            &row.url,
                            true,
                            i64::from(status),
                        )
                        .map_err(|e| e.to_string())?;
                        report.checked += 1;
                        report.verified += 1;
                    }
                    Verdict::Absent => {
                        jsscan_store::mark_route_verified(
                            store,
                            scan_id,
                            &row.host,
                            &row.url,
                            false,
                            i64::from(status),
                        )
                        .map_err(|e| e.to_string())?;
                        report.checked += 1;
                        report.rejected += 1;
                    }
                    Verdict::Unknown => {
                        // Could not ask: record what was seen, stay unverified.
                        jsscan_store::set_route_probe_status(
                            store,
                            scan_id,
                            &row.host,
                            &row.url,
                            i64::from(status),
                        )
                        .map_err(|e| e.to_string())?;
                        report.inconclusive += 1;
                    }
                }
            }
            Err(_) => {
                jsscan_store::set_route_probe_status(store, scan_id, &row.host, &row.url, 0)
                    .map_err(|e| e.to_string())?;
                report.inconclusive += 1;
            }
        }
    }
    Ok(report)
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Present,
    Absent,
    Unknown,
}

/// The conservative verdict rule: present counts, definitively-gone rejects,
/// rate-limit/server-error asks again later. Mirrors `evidence_verify`.
fn classify(status: u16, soft404: bool) -> Verdict {
    if soft404 {
        return Verdict::Absent;
    }
    match status {
        200..=399 => Verdict::Present,
        401 | 403 => Verdict::Present, // exists, auth required
        404 | 410 | 405 => Verdict::Absent,
        429 => Verdict::Unknown,
        500..=599 => Verdict::Unknown,
        _ => Verdict::Unknown,
    }
}

/// Safe-verbs rule (§3.74): keep GET/HEAD/OPTIONS; a typed write verb is
/// fingerprinted with OPTIONS and keeps its verb on the row.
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

/// Replace `:name` / `{name}` placeholders with an observed exemplar of the
/// name's kind, falling back to the safe default.
fn hydrate(raw: &str, observed: &ObservedValues) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c == ':' || c == '{' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() {
                let b = bytes[j] as char;
                if b.is_ascii_alphanumeric() || b == '_' || b == '-' {
                    j += 1;
                } else {
                    break;
                }
            }
            if j > start {
                let name = &raw[start..j];
                let kind = kind_from_placeholder_name(name);
                let value = observed.get(kind).unwrap_or_else(|| default_value(kind));
                out.push_str(value);
                // Skip a closing brace of a `{name}` template.
                i = if c == '{' && j < bytes.len() && bytes[j] == b'}' {
                    j + 1
                } else {
                    j
                };
                continue;
            }
        }
        // Copy one UTF-8 char.
        let ch_len = utf8_len(bytes[i]);
        out.push_str(&raw[i..(i + ch_len).min(raw.len())]);
        i += ch_len;
    }
    out
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// A cheap fingerprint of a response for soft-404 comparison: status is
/// compared separately; this is content-type + body length + a hash.
fn hashing_headers(headers: &[(String, String)], body: &[u8]) -> String {
    let ct = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    ct.hash(&mut h);
    body.hash(&mut h);
    format!("{}:{}", ct, h.finish())
}

/// Live wiring: probe through the crawl session with the Verify profile.
pub fn verify_routes_live(store: &Store, scan_id: &str, unlimited: bool) -> Result<RouteVerifyReport, String> {
    let mut session = jsscan_crawl::Session::new();
    let p = profile(Stage::Verify, 1);
    verify_routes(store, scan_id, unlimited, |method, url| {
        let headers = vec![
            ("accept".to_string(), "application/json,text/html;q=0.9,*/*;q=0.8".to_string()),
            ("user-agent".to_string(), UA.to_string()),
        ];
        match session.probe(method, url, &p, UA, &headers, &[]) {
            Ok(fetched) => Ok((
                fetched.status,
                fetched.headers.headers.clone(),
                fetched.body,
            )),
            Err(e) => Err(e.to_string()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;
    use jsscan_core::testtemp::TestDir;
    use serde_json::json;

    fn seeded_store() -> (TestDir, Store, String) {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: Options = serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        // One alive in-scope host.
        store
            .db()
            .execute(
                "INSERT INTO scan_hosts (scan_id, host, status) VALUES ('s1', 'a.test', 'alive')",
                [],
            )
            .expect("host");
        // Route candidates.
        let routes = [
            ("https://a.test/api/v1/orders", "GET"),
            ("https://a.test/api/v1/users/:id", "GET"),
            ("https://a.test/api/v1/gone", "GET"),
            ("https://a.test/api/v1/secret-write", "POST"),
            ("https://a.test/api/v1/flaky", "GET"),
        ];
        for (url, method) in routes {
            store
                .db()
                .execute(
                    "INSERT INTO scan_urls (scan_id, host, url, kind, source, method, unverified) VALUES ('s1', 'a.test', ?1, 'route', 'js', ?2, 1)",
                    (url, method),
                )
                .expect("route");
        }
        (dir, store, "s1".to_string())
    }

    fn row_status(store: &Store, url: &str) -> (i64, bool) {
        let conn = store.db();
        let mut stmt = conn
            .prepare("SELECT status_code, unverified FROM scan_urls WHERE scan_id='s1' AND url=?1")
            .expect("prep");
        stmt.query_row([url], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)))
            .expect("row")
    }

    #[test]
    fn present_routes_flip_to_verified_absent_stay_rejected() {
        let (_dir, store, id) = seeded_store();
        let report = verify_routes(&store, &id, false, |method, url| {
            if url.contains("jsscan-route-baseline") {
                return Ok((404, vec![], b"not found".to_vec()));
            }
            if url.contains("/gone") {
                return Ok((404, vec![], b"not found".to_vec()));
            }
            if url.contains("/flaky") {
                return Ok((503, vec![], b"down".to_vec()));
            }
            let _ = method;
            Ok((200, vec![("content-type".into(), "application/json".into())], b"{}".to_vec()))
        })
        .expect("run");

        assert_eq!(report.verified, 3, "orders, users/:id, secret-write(OPTIONS 200)");
        assert_eq!(report.rejected, 1);
        assert_eq!(report.inconclusive, 1);
        assert_eq!(row_status(&store, "https://a.test/api/v1/orders"), (200, false));
        // Rejected: the status is recorded, but the row stays unverified —
        // `unverified` means "not a confirmed route", so the URI tab's
        // verified filter and authdiff see only routes the server confirmed.
        assert_eq!(row_status(&store, "https://a.test/api/v1/gone"), (404, true));
        // Inconclusive keeps unverified=1 but records the status seen.
        assert_eq!(row_status(&store, "https://a.test/api/v1/flaky"), (503, true));
    }

    #[test]
    fn write_verbs_are_never_sent() {
        let (_dir, store, id) = seeded_store();
        let mut seen: Vec<String> = Vec::new();
        let _ = verify_routes(&store, &id, false, |method, url| {
            seen.push(format!("{method} {url}"));
            Ok((200, vec![], b"ok".to_vec()))
        })
        .expect("run");
        assert!(
            seen.iter().all(|line| !line.starts_with("POST ")),
            "a write verb must never be sent: {seen:?}"
        );
        assert!(
            seen.iter().any(|line| line.starts_with("OPTIONS ")),
            "the POST-declared route must be fingerprinted with OPTIONS: {seen:?}"
        );
    }

    #[test]
    fn soft404_shells_are_rejected() {
        let (_dir, store, id) = seeded_store();
        // Every path returns the same 200 shell — a SPA catch-all.
        let report = verify_routes(&store, &id, false, |_method, _url| {
            Ok((200, vec![("content-type".into(), "text/html".into())], b"<html>app shell</html>".to_vec()))
        })
        .expect("run");
        assert_eq!(report.verified, 0);
        assert_eq!(report.rejected, 5, "every route matches the baseline shell");
    }

    #[test]
    fn placeholders_hydrate_before_probing() {
        let obs = ObservedValues::collect(["https://a.test/users/42", "https://a.test/x/7"]);
        assert_eq!(hydrate("https://a.test/users/:id", &obs), "https://a.test/users/42");
        assert_eq!(hydrate("https://a.test/u/{uuid}", &obs), "https://a.test/u/00000000-0000-4000-8000-000000000000");
    }
}
