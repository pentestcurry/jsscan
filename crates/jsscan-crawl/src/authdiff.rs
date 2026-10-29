//! Auth-diff: does the same resource answer the same way to two identities?
//!
//! The comparison is between **the same request made once authenticated and once not**.
//! Three verdicts come out of it, and the interesting one is the third:
//!
//! - `auth_walls` — the unauthenticated request was refused (401/403). That is the
//!   endpoint working as intended, and it is worth recording precisely because a scan
//!   full of auth walls is a healthy result, not an empty one.
//! - `potential_bac` — both identities got the same 2xx, the same top-level JSON keys,
//!   and bodies within 5%. Something answered that should probably have been refused.
//! - `confirmed_idor` — a *different* object came back for a different id, or (the
//!   create/read sweep) an object the primary identity created could be read back by the
//!   second identity. The first is inferred; the second has the object as evidence.
//!
//! Most of the code here exists to **not** report a finding. A status page served to a
//! logged-out session is a 2xx with matching keys and a similar size; without the marker
//! check every login redirect in the application would be a "potential BAC". The
//! fallback for non-JSON bodies is a size comparison, because there are no keys to
//! compare and inventing some would be worse than admitting the rule cannot speak.
//!
//! Two rules about what is replayed are worth stating, because both save the target from
//! pointless writes:
//!
//! - **Targets are scored before they are capped**, so an `/admin` route is never dropped
//!   in favour of a route that merely happened to be verified earlier; an unlimited scan
//!   lifts the 60-route cap entirely.
//! - **A write is only replayed where the extraction recorded a body shape.** A POST with
//!   an invented body is a different request from the one the application makes, and a
//!   sweep that creates junk proves nothing about the real endpoint.
//!
//! Ported from `internal/crawl/authdiff.go`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::body_payload::{body_payload_for, body_shape_key, mutate_body_identifier};
use crate::mutate::{different_value, kind_preference};
use crate::observed::{classify_value, ObservedValues, KIND_SLUG};

/// The unauthenticated request was refused.
pub const AUTH_WALL: &str = "auth_walls";
/// Both identities were served the same resource.
pub const POTENTIAL_BAC: &str = "potential_bac";
/// A mutated identifier, or a created object, crossed records.
pub const CONFIRMED_IDOR: &str = "confirmed_idor";

/// The identity names a replay can carry.
pub const SECONDARY_IDENTITY: &str = "secondary_auth";
pub const UNAUTHENTICATED: &str = "unauthenticated";

/// How many skeletons a capped crawl replays. An unlimited crawl lifts it.
pub const MAX_TARGETS: usize = 60;
/// How many objects the create/read sweep tries: three requests each at most.
pub const MAX_CREATE_READ: usize = 10;

/// How much two body sizes may differ and still count as "the same".
pub const LEN_TOLERANCE: f64 = 0.05;

/// Words a failed or redirected action page uses.
const STATUS_PAGE_MARKERS: [&str; 13] = [
    "unauthorized",
    "forbidden",
    "access denied",
    "sign in",
    "signin",
    "log in",
    "login required",
    "authentication required",
    "not authorized",
    "session expired",
    "redirecting",
    "you must log in",
    "please log in",
];

/// One probe's observable result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub status: u16,
    pub length: usize,
    /// Top-level JSON keys, sorted. `None` for a non-JSON body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    pub status_page: bool,
}

impl Probe {
    /// Build a probe from a response.
    pub fn new(status: u16, content_type: &str, body: &[u8]) -> Self {
        let keys = top_level_keys(body);
        let status_page = looks_like_status_page(content_type, body);
        Self {
            status,
            length: body.len(),
            keys,
            status_page,
        }
    }
}

/// One verified route the replay may send.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Route {
    pub host: String,
    pub url: String,
    pub method: String,
    pub status_code: i64,
    pub unverified: bool,
}

/// One fully-specified replay: method, URL, and the body a write needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Replay {
    pub url: String,
    pub method: String,
    pub payload: Vec<u8>,
    pub content_type: String,
}

/// One request as the requester receives it.
#[derive(Debug, Clone, Copy)]
pub struct ReplayRequest<'a> {
    pub url: &'a str,
    pub method: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub content_type: &'a str,
}

/// The response to one replay: status, content type, body.
pub type Response = Option<(u16, String, Vec<u8>)>;

/// The request function the replay drives. Injected so the whole stage can be tested
/// without two identities, and `FnMut` because the sweep issues requests as it learns
/// the identifiers it needs.
pub type Requester<'a> = dyn FnMut(&ReplayRequest<'_>) -> Response + 'a;

/// One row the replay produced, before the store sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffRow {
    pub host: String,
    pub url: String,
    pub method: String,
    pub auth_status: u16,
    pub unauth_status: u16,
    pub verdict: &'static str,
    pub note: String,
    pub second_id: String,
}

/// What the create/read sweep did, for the coverage note.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreateReadStats {
    pub attempts: usize,
    pub confirmed: usize,
    pub walls: usize,
}

/// The inputs the sweep needs beyond the routes themselves.
pub struct SweepContext<'a> {
    pub auth_headers: &'a [(String, String)],
    pub second_headers: &'a [(String, String)],
    pub second_identity: &'a str,
    pub observed: &'a ObservedValues,
    pub body_shapes: &'a BTreeMap<String, String>,
    pub body_types: &'a BTreeMap<String, String>,
}

/// The verdict for a pair, or `None` with a note explaining why there is none.
pub fn classify(auth: &Probe, unauth: &Probe) -> (Option<&'static str>, String) {
    if unauth.status == 401 || unauth.status == 403 {
        return (
            Some(AUTH_WALL),
            format!("unauthenticated requests are refused ({})", unauth.status),
        );
    }

    if (200..300).contains(&unauth.status) && auth.status == unauth.status {
        if auth.status_page && unauth.status_page {
            return (
                None,
                "same 2xx status-page body (not a BAC signal)".to_string(),
            );
        }

        match (&auth.keys, &unauth.keys) {
            (Some(auth_keys), Some(unauth_keys)) => {
                let equal = auth_keys == unauth_keys;
                if equal && len_diff_within(auth, unauth) {
                    return (
                        Some(POTENTIAL_BAC),
                        "same 2xx, matching top-level keys and sizes (±5%)".to_string(),
                    );
                }
                if equal {
                    return (
                        None,
                        "same 2xx, matching keys, sizes diverge >5%".to_string(),
                    );
                }
                return (
                    None,
                    "same 2xx status, different top-level keys".to_string(),
                );
            }
            _ => {
                // No keys to compare: size is all the rule can speak for.
                return if len_diff_within(auth, unauth) {
                    (
                        Some(POTENTIAL_BAC),
                        "same 2xx, matching body sizes (non-JSON responses)".to_string(),
                    )
                } else {
                    (None, "same 2xx, differing body sizes".to_string())
                };
            }
        }
    }

    if unauth.status == auth.status {
        return (None, format!("both contexts answer {}", unauth.status));
    }
    (None, format!("status {} vs {}", auth.status, unauth.status))
}

/// Replay one request as two identities and classify the pair.
///
/// A side that fails to answer entirely is `None` from the requester and produces no
/// verdict: "the request failed" is not "the resource is exposed".
pub fn diff(
    url: &str,
    method: &str,
    auth_headers: &[(String, String)],
    second_headers: &[(String, String)],
    request: &mut Requester<'_>,
) -> (Option<&'static str>, String) {
    // An empty primary identity would compare anonymous against anonymous and report the
    // whole site. Refusing here is the difference between a missing finding and a flood
    // of false ones.
    if auth_headers.is_empty() {
        return (None, "no authenticated identity configured".to_string());
    }

    let replay = Replay {
        url: url.to_string(),
        method: method.to_string(),
        ..Replay::default()
    };
    let Some(auth) = replay_once(request, &replay, auth_headers) else {
        return (None, "authenticated request failed".to_string());
    };
    let Some(unauth) = replay_once(request, &replay, second_headers) else {
        return (None, "second request failed".to_string());
    };
    classify(&auth, &unauth)
}

/// Replay both identities and return the statuses with the verdict.
///
/// The runner needs the statuses for the row; asking twice would double the traffic for
/// numbers the comparison already had in hand.
pub fn compare(
    replay: &Replay,
    auth_headers: &[(String, String)],
    second_headers: &[(String, String)],
    second_identity: &str,
    request: &mut Requester<'_>,
) -> Option<DiffRow> {
    let auth = replay_once(request, replay, auth_headers)?;
    let unauth = replay_once(request, replay, second_headers)?;
    let (verdict, note) = classify(&auth, &unauth);
    Some(DiffRow {
        host: host_of(&replay.url),
        url: replay.url.clone(),
        method: replay.method.clone(),
        auth_status: auth.status,
        unauth_status: unauth.status,
        verdict: verdict.unwrap_or(""),
        note,
        second_id: second_identity.to_string(),
    })
}

/// Replay both identities, confirm a potential BAC by mutating the identifier, and return
/// the row.
///
/// The confirmation needs the authenticated probe from the first pair, so it happens here
/// rather than in a second pass that would ask for the same response again.
pub fn compare_with_confirmation(
    replay: &Replay,
    auth_headers: &[(String, String)],
    second_headers: &[(String, String)],
    second_identity: &str,
    observed: &ObservedValues,
    request: &mut Requester<'_>,
) -> Option<DiffRow> {
    let auth = replay_once(request, replay, auth_headers)?;
    let unauth = replay_once(request, replay, second_headers)?;
    let (verdict, note) = classify(&auth, &unauth);

    let mut row = DiffRow {
        host: host_of(&replay.url),
        url: replay.url.clone(),
        method: replay.method.clone(),
        auth_status: auth.status,
        unauth_status: unauth.status,
        verdict: verdict.unwrap_or(""),
        note,
        second_id: second_identity.to_string(),
    };
    if verdict == Some(POTENTIAL_BAC) && confirm(replay, auth_headers, observed, &auth, request) {
        row.verdict = CONFIRMED_IDOR;
        row.note =
            "a different identifier returned a matching object (2xx, same keys, ±5%)".to_string();
    }
    Some(row)
}

/// The number of targets a run may replay: none for an unlimited scan.
pub fn auth_diff_limit(unlimited: bool) -> usize {
    if unlimited {
        0
    } else {
        MAX_TARGETS
    }
}

/// Score a route by replay interest: roots and administrative/API surfaces first.
pub fn priority(raw_url: &str) -> i32 {
    let Ok(parsed) = Url::parse(raw_url) else {
        return 0;
    };
    let path = parsed.path().to_lowercase();
    let mut score = 0;
    if path.is_empty() || path == "/" {
        score += 20;
    }
    if [
        "/api/",
        "/graphql",
        "/admin",
        "/auth",
        "/internal",
        "/webhook",
    ]
    .iter()
    .any(|marker| path.contains(marker))
    {
        score += 15;
    }
    if ["/swagger", "/openapi", "/metrics", "/debug", "/actuator"]
        .iter()
        .any(|marker| path.contains(marker))
    {
        score += 10;
    }
    score
}

/// Filter to replayable routes, score them, and cap *after* scoring.
///
/// Returns the targets and how many routes were replayable before the cap, so a capped
/// run cannot be reported as a complete sweep.
pub fn prioritise(routes: &[Route], limit: usize) -> (Vec<Route>, usize) {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut candidates: Vec<(Route, i32, usize)> = Vec::new();
    for route in routes {
        if route.unverified || route.url.is_empty() {
            continue;
        }
        if route.status_code < 200 || route.status_code >= 400 {
            continue;
        }
        if !seen.insert(route.url.as_str()) {
            continue;
        }
        let order = candidates.len();
        candidates.push((route.clone(), priority(&route.url), order));
    }
    // First-seen wins ties, so the order is deterministic where Go's sort is not.
    candidates.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.2.cmp(&right.2)));
    let replayable = candidates.len();
    if limit > 0 && candidates.len() > limit {
        candidates.truncate(limit);
    }
    (
        candidates.into_iter().map(|(route, _, _)| route).collect(),
        replayable,
    )
}

/// Build the body a write-verb replay sends: the recorded shape, hydrated with typed
/// placeholders. `None` means "do not write here" — a non-write verb, or a multipart body
/// whose boundary cannot be invented.
pub fn replay_payload(
    method: &str,
    raw_url: &str,
    observed: &ObservedValues,
    body_shapes: &BTreeMap<String, String>,
    body_types: &BTreeMap<String, String>,
) -> (Option<Vec<u8>>, String) {
    let method = method.to_uppercase();
    if method != "POST" && method != "PUT" && method != "PATCH" {
        return (None, String::new());
    }
    let mut payload = b"{}".to_vec();
    let mut content_type = "application/json".to_string();
    let key = body_shape_key(&method, raw_url);
    if let Some(stated) = body_types.get(&key).filter(|value| !value.is_empty()) {
        content_type = stated.clone();
    }
    if let Some(shape) = body_shapes.get(&key) {
        match body_payload_for(shape, &content_type, observed) {
            Some(built) => payload = built.into_bytes(),
            None if content_type.to_lowercase().contains("multipart/") => {
                // A multipart boundary and its parts cannot be invented; send nothing
                // rather than a JSON object under a multipart type.
                return (None, String::new());
            }
            None => {}
        }
    }
    (Some(payload), content_type)
}

/// The owner-versus-second read comparison.
pub fn same_shape(owner: &Probe, second: &Probe) -> bool {
    match (&owner.keys, &second.keys) {
        (Some(owner), Some(second)) => owner == second,
        (None, None) => len_diff_within(owner, second),
        _ => false,
    }
}

/// The identifier a creation response named.
///
/// A key literally named `id`/`*_id`/`uuid` counts even when its value is a plain string,
/// because the API said that is the object's id; a bare slug under an unrelated key does
/// not, because prose values (`"created"`, `"ok"`) are not object names.
pub fn strongest_created_identifier(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    // Go's weakest eligible rank: `len(kindPreference)`.
    let named_rank = 5u8;
    let mut best: Option<(String, u8)> = None;
    for (key, value) in object {
        let text = match value {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Number(number) => {
                let Some(integer) = number.as_i64() else {
                    continue;
                };
                if number.as_f64() != Some(integer as f64) {
                    continue; // a non-integer number is data, not an identifier
                }
                integer.to_string()
            }
            _ => continue,
        };
        let kind = classify_value(&text);
        let lower = key.to_lowercase();
        let id_name = lower == "id" || lower.ends_with("_id") || lower == "uuid";
        let rank = kind_preference(kind);
        let rank = if rank == u8::MAX {
            if id_name && !text.trim().is_empty() {
                named_rank
            } else {
                continue;
            }
        } else if kind == KIND_SLUG && !id_name {
            continue;
        } else {
            rank
        };
        if best
            .as_ref()
            .map(|(_, current)| rank < *current)
            .unwrap_or(true)
        {
            best = Some((text, rank));
        }
    }
    best.map(|(text, _)| text).filter(|text| !text.is_empty())
}

/// Rewrite the most identifier-like path segment to the given value.
///
/// Only the strong kinds qualify: a slug segment is usually a collection word
/// ("orders"), and planting an id over it spends a request the owner-read gate refuses.
pub fn substitute_identifier(raw_url: &str, value: &str) -> Option<String> {
    let mut parsed = Url::parse(raw_url).ok()?;
    let mut segments = path_segments(&parsed);
    let mut best: Option<usize> = None;
    let mut best_rank = kind_preference(KIND_SLUG);
    for (index, segment) in segments.iter().enumerate() {
        let rank = kind_preference(classify_value(segment));
        if rank < best_rank {
            best = Some(index);
            best_rank = rank;
        }
    }
    let index = best?;
    segments[index] = value.to_string();
    parsed.set_path(&segments.join("/"));
    Some(parsed.to_string())
}

/// Rewrite the most identifier-like path segment to a different value of the same kind.
pub fn mutate_identifier(raw_url: &str, observed: &ObservedValues) -> Option<String> {
    let mut parsed = Url::parse(raw_url).ok()?;
    let mut segments = path_segments(&parsed);
    let mut best: Option<usize> = None;
    let mut best_rank = u8::MAX;
    for (index, segment) in segments.iter().enumerate() {
        let rank = kind_preference(classify_value(segment));
        if rank < best_rank {
            best = Some(index);
            best_rank = rank;
        }
    }
    let index = best?;
    let next = different_value(classify_value(&segments[index]), &segments[index], observed)?;
    segments[index] = next;
    parsed.set_path(&segments.join("/"));
    Some(parsed.to_string())
}

/// Does a mutated request still answer with a matching object?
///
/// Something has to actually change, or a 2xx on the identical request would be read as a
/// confirmed IDOR.
pub fn confirm(
    replay: &Replay,
    auth_headers: &[(String, String)],
    observed: &ObservedValues,
    baseline: &Probe,
    request: &mut Requester<'_>,
) -> bool {
    let mut changed = false;

    let mutated_url = match mutate_identifier(&replay.url, observed) {
        Some(mutated) if mutated != replay.url => {
            changed = true;
            mutated
        }
        _ => replay.url.clone(),
    };
    let mutated_body = match mutate_body_identifier(&replay.payload, observed) {
        Some(body) => {
            changed = true;
            body.into_bytes()
        }
        None => replay.payload.clone(),
    };
    if !changed {
        return false;
    }

    let mutated = Replay {
        url: mutated_url,
        method: replay.method.clone(),
        payload: mutated_body,
        content_type: "application/json".to_string(),
    };
    let Some(probe) = replay_once(request, &mutated, auth_headers) else {
        return false;
    };
    if !(200..300).contains(&probe.status) {
        return false;
    }
    match (&baseline.keys, &probe.keys) {
        (Some(baseline_keys), Some(probe_keys)) => {
            baseline_keys == probe_keys && len_diff_within(baseline, &probe)
        }
        // No keys to compare: the size is all the rule can speak for.
        _ => len_diff_within(baseline, &probe),
    }
}

/// The create/read sweep: an object created as the primary identity, read back by both.
///
/// This is the IDOR check the identifier mutation can never be: the object exists because
/// the sweep made it, where a mutated id might not exist at all.
pub fn create_read_sweep(
    targets: &[Route],
    context: &SweepContext<'_>,
    request: &mut Requester<'_>,
) -> (Vec<DiffRow>, CreateReadStats) {
    let mut stats = CreateReadStats::default();
    let mut rows: Vec<DiffRow> = Vec::new();

    for route in targets {
        if stats.attempts >= MAX_CREATE_READ {
            break;
        }
        let method = route.method.trim().to_uppercase();
        let method = if method.is_empty() || method == "?" {
            "GET".to_string()
        } else {
            method
        };
        let (payload, content_type) = replay_payload(
            &method,
            &route.url,
            context.observed,
            context.body_shapes,
            context.body_types,
        );
        let Some(payload) = payload else {
            continue; // not a write route, or a body the extraction cannot shape
        };
        stats.attempts += 1;

        let create = Replay {
            url: route.url.clone(),
            method: method.clone(),
            payload: payload.clone(),
            content_type: content_type.clone(),
        };
        let Some((create_status, _create_type, create_body)) =
            request_once(request, &create, context.auth_headers)
        else {
            continue;
        };
        if !(200..300).contains(&create_status) {
            continue;
        }
        let Some(identifier) = strongest_created_identifier(&create_body) else {
            continue; // created something but named no identifier — nothing to read
        };

        let escaped = path_escape(&identifier);
        let mut candidates = vec![format!("{}/{}", route.url.trim_end_matches('/'), escaped)];
        if let Some(substituted) = substitute_identifier(&route.url, &escaped) {
            if substituted != candidates[0] {
                // An update-shaped route (/api/orders/{id}) names the object in its own
                // path; try that shape before the appended one.
                candidates.insert(0, substituted);
            }
        }

        for read_url in candidates {
            let read = Replay {
                url: read_url.clone(),
                method: "GET".to_string(),
                ..Replay::default()
            };
            let Some(owner) = replay_once(request, &read, context.auth_headers) else {
                continue;
            };
            if !(200..300).contains(&owner.status) || owner.status_page {
                continue; // the owner cannot read it here, so a B read proves nothing
            }
            let Some(second) = replay_once(request, &read, context.second_headers) else {
                continue;
            };
            if second.status == 401 || second.status == 403 {
                stats.walls += 1;
                break; // the other shape will hit the same wall
            }
            if (200..300).contains(&second.status)
                && !second.status_page
                && same_shape(&owner, &second)
            {
                stats.confirmed += 1;
                rows.push(DiffRow {
                    host: route.host.clone(),
                    url: read_url,
                    method: format!("{method}→GET"),
                    auth_status: owner.status,
                    unauth_status: second.status,
                    verdict: CONFIRMED_IDOR,
                    note: format!(
                        "object created by the primary identity ({method} {create_status}) and read back by the second identity ({}, {}) with a matching body — the object belongs to A",
                        context.second_identity, second.status
                    ),
                    second_id: context.second_identity.to_string(),
                });
                break;
            }
        }
    }

    (rows, stats)
}

fn replay_once(
    request: &mut Requester<'_>,
    replay: &Replay,
    headers: &[(String, String)],
) -> Option<Probe> {
    let (status, content_type, body) = request_once(request, replay, headers)?;
    Some(Probe::new(status, &content_type, &body))
}

fn request_once(
    request: &mut Requester<'_>,
    replay: &Replay,
    headers: &[(String, String)],
) -> Response {
    request(&ReplayRequest {
        url: &replay.url,
        method: &replay.method,
        headers,
        body: &replay.payload,
        content_type: &replay.content_type,
    })
}

/// Are the two body sizes within tolerance of each other?
pub fn len_diff_within(auth: &Probe, unauth: &Probe) -> bool {
    let larger = auth.length.max(unauth.length) as f64;
    if larger == 0.0 {
        return true;
    }
    let difference = (auth.length as f64 - unauth.length as f64).abs();
    difference / larger <= LEN_TOLERANCE
}

/// Does this body look like a login/refusal page rather than content?
///
/// The size bound matters as much as the markers: a 200 KB documentation page that
/// mentions "sign in" once is content, and calling it a status page would suppress a
/// real finding.
pub fn looks_like_status_page(content_type: &str, body: &[u8]) -> bool {
    if body.is_empty() || body.len() > 16384 {
        return false;
    }
    let content_type = content_type.to_lowercase();
    let html = content_type.contains("html");
    let json = content_type.contains("json");
    if !html && !json {
        return false;
    }

    let lowered = String::from_utf8_lossy(body).to_lowercase();
    STATUS_PAGE_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
}

/// Top-level keys of a JSON object, or `None` when the body is not one.
fn top_level_keys(body: &[u8]) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    if object.is_empty() {
        return None;
    }
    Some(object.keys().cloned().collect())
}

fn path_segments(parsed: &Url) -> Vec<String> {
    parsed.path().split('/').map(str::to_string).collect()
}

fn host_of(raw_url: &str) -> String {
    Url::parse(raw_url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_string))
        .unwrap_or_default()
}

/// Percent-encode one path segment (Go's `url.PathEscape` for the values we plant).
fn path_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_probe(status: u16, body: &str) -> Probe {
        Probe::new(status, "application/json", body.as_bytes())
    }

    fn request_for<'a>(f: impl FnMut(&ReplayRequest<'_>) -> Response + 'a) -> Box<Requester<'a>> {
        Box::new(f)
    }

    #[test]
    fn an_anonymous_request_refused_is_an_auth_wall() {
        let mut request = request_for(|req: &ReplayRequest<'_>| {
            if req.headers.is_empty() {
                Some((403, "text/html".to_string(), b"forbidden".to_vec()))
            } else {
                Some((200, "application/json".to_string(), br#"{"id":1}"#.to_vec()))
            }
        });
        let (verdict, _) = diff(
            "https://a.test/api/x",
            "GET",
            &[("authorization".to_string(), "Bearer t".to_string())],
            &[],
            &mut *request,
        );
        assert_eq!(verdict, Some(AUTH_WALL));
    }

    #[test]
    fn the_same_body_for_both_identities_is_a_potential_bac() {
        let mut request = request_for(|_: &ReplayRequest<'_>| {
            Some((
                200,
                "application/json".to_string(),
                br#"{"id":1,"name":"x"}"#.to_vec(),
            ))
        });
        let (verdict, _) = diff(
            "https://a.test/api/x",
            "GET",
            &[("authorization".to_string(), "Bearer t".to_string())],
            &[],
            &mut *request,
        );
        assert_eq!(verdict, Some(POTENTIAL_BAC));
    }

    #[test]
    fn no_authenticated_identity_means_no_verdict() {
        let mut request = request_for(|_: &ReplayRequest<'_>| {
            Some((200, "application/json".to_string(), b"{}".to_vec()))
        });
        let (verdict, note) = diff("https://a.test/x", "GET", &[], &[], &mut *request);
        assert_eq!(
            verdict, None,
            "anonymous vs anonymous would flag the whole site"
        );
        assert!(note.contains("no authenticated identity"));
    }

    #[test]
    fn a_failed_request_is_not_a_finding() {
        let mut request = request_for(|_: &ReplayRequest<'_>| None);
        let (verdict, note) = diff(
            "https://a.test/x",
            "GET",
            &[("authorization".to_string(), "Bearer t".to_string())],
            &[],
            &mut *request,
        );
        assert_eq!(verdict, None);
        assert!(note.contains("failed"));
    }

    #[test]
    fn a_refusal_is_an_auth_wall() {
        let (verdict, note) = classify(&json_probe(200, r#"{"a":1}"#), &json_probe(403, "{}"));
        assert_eq!(verdict, Some(AUTH_WALL));
        assert!(note.contains("403"));
    }

    #[test]
    fn the_same_json_with_the_same_keys_and_size_is_a_potential_bac() {
        let (verdict, _) = classify(
            &json_probe(200, r#"{"id":1,"name":"x"}"#),
            &json_probe(200, r#"{"id":1,"name":"x"}"#),
        );
        assert_eq!(verdict, Some(POTENTIAL_BAC));
    }

    #[test]
    fn different_keys_is_not_a_finding() {
        let (verdict, note) = classify(
            &json_probe(200, r#"{"id":1,"name":"x"}"#),
            &json_probe(200, r#"{"error":"log in"}"#),
        );
        assert_eq!(verdict, None);
        assert!(note.contains("different top-level keys"));
    }

    #[test]
    fn a_login_page_served_to_both_is_not_a_finding() {
        let page = b"<html>Please log in to continue</html>";
        let auth = Probe::new(200, "text/html", page);
        let unauth = Probe::new(200, "text/html", page);
        let (verdict, note) = classify(&auth, &unauth);
        assert_eq!(
            verdict, None,
            "every login redirect would otherwise be a BAC"
        );
        assert!(note.contains("status-page"));
    }

    #[test]
    fn a_large_page_mentioning_sign_in_is_content_not_a_status_page() {
        let mut body = vec![b'x'; 20000];
        body.extend_from_slice(b" sign in ");
        assert!(!looks_like_status_page("text/html", &body));
    }

    #[test]
    fn a_non_json_pair_falls_back_to_size() {
        let same = classify(
            &Probe::new(200, "text/plain", &[b'a'; 100]),
            &Probe::new(200, "text/plain", &[b'a'; 100]),
        );
        assert_eq!(same.0, Some(POTENTIAL_BAC));
        assert!(same.1.contains("non-JSON"));

        let different = classify(
            &Probe::new(200, "text/plain", &[b'a'; 100]),
            &Probe::new(200, "text/plain", &[b'a'; 400]),
        );
        assert_eq!(different.0, None);
    }

    #[test]
    fn the_size_tolerance_is_five_percent() {
        let close = Probe {
            status: 200,
            length: 1000,
            keys: None,
            status_page: false,
        };
        let within = Probe {
            length: 1040,
            ..close.clone()
        };
        let beyond = Probe {
            length: 1100,
            ..close.clone()
        };
        assert!(len_diff_within(&close, &within));
        assert!(!len_diff_within(&close, &beyond));
    }

    #[test]
    fn two_different_errors_are_not_a_finding() {
        let (verdict, note) = classify(&json_probe(500, "{}"), &json_probe(404, "{}"));
        assert_eq!(verdict, None);
        assert!(note.contains("500 vs 404"));
    }

    #[test]
    fn targets_are_scored_before_the_cap() {
        let route = |url: &str, status: i64, unverified: bool| Route {
            host: "a.test".to_string(),
            url: url.to_string(),
            method: "GET".to_string(),
            status_code: status,
            unverified,
        };
        let routes = vec![
            route("https://a.test/about", 200, false),
            route("https://a.test/admin/users", 200, false),
            route("https://a.test/", 200, false),
            route("https://a.test/api/x", 401, false),
            route("https://a.test/gone", 404, false),
            route("https://a.test/route", 200, true),
            route("https://a.test/admin/users", 200, false),
        ];

        let (targets, replayable) = prioritise(&routes, 2);
        assert_eq!(
            replayable, 3,
            "the 404, unverified and duplicate are dropped"
        );
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].url, "https://a.test/", "root scores 20");
        assert_eq!(
            targets[1].url, "https://a.test/admin/users",
            "admin scores 15 and keeps its first-seen place"
        );

        let (all, _) = prioritise(&routes, 0);
        assert_eq!(all.len(), 3, "limit 0 means no cap");
    }

    #[test]
    fn a_write_body_comes_from_the_recorded_shape() {
        let mut shapes = BTreeMap::new();
        let mut types = BTreeMap::new();
        let url = "https://a.test/api/orders";
        let key = body_shape_key("POST", url);
        shapes.insert(key.clone(), "{title,qty}".to_string());
        types.insert(key, "application/json".to_string());
        let observed = ObservedValues::new();

        let (payload, content_type) = replay_payload("POST", url, &observed, &shapes, &types);
        let payload = payload.expect("write route");
        assert!(String::from_utf8_lossy(&payload).contains("\"title\""));
        assert_eq!(content_type, "application/json");

        let (none, _) = replay_payload("GET", url, &observed, &shapes, &types);
        assert_eq!(none, None, "a read is not a write");
    }

    #[test]
    fn a_multipart_write_without_a_boundary_is_not_attempted() {
        let mut shapes = BTreeMap::new();
        let mut types = BTreeMap::new();
        let url = "https://a.test/api/upload";
        let key = body_shape_key("POST", url);
        shapes.insert(key.clone(), "{file}".to_string());
        types.insert(key, "multipart/form-data".to_string());

        let (payload, content_type) =
            replay_payload("POST", url, &ObservedValues::new(), &shapes, &types);
        assert_eq!(payload, None);
        assert_eq!(content_type, "");
    }

    #[test]
    fn the_strongest_created_identifier_is_chosen() {
        assert_eq!(
            strongest_created_identifier(br#"{"title":"x","id":701}"#),
            Some("701".to_string())
        );
        assert_eq!(
            strongest_created_identifier(
                br#"{"order_ref":"a8f3c2d1-1111-4222-8333-444455556666"}"#
            ),
            Some("a8f3c2d1-1111-4222-8333-444455556666".to_string())
        );
        assert_eq!(
            strongest_created_identifier(br#"{"message":"created"}"#),
            None
        );
        assert_eq!(
            strongest_created_identifier(br#"{"external_ref":"ord-20931-x"}"#),
            None,
            "a bare slug under a non-id key is too weak to name an object"
        );
    }

    #[test]
    fn an_identifier_segment_is_substituted_but_a_collection_is_not() {
        assert_eq!(
            substitute_identifier("https://api.example.com/orders/42/items", "777"),
            Some("https://api.example.com/orders/777/items".to_string())
        );
        assert_eq!(
            substitute_identifier("https://api.example.com/orders", "777"),
            None,
            "no identifier segment"
        );
    }

    #[test]
    fn the_sweep_confirms_the_object_it_created() {
        let mut request = request_for(|req: &ReplayRequest<'_>| {
            let url = req.url;
            let owner = req
                .headers
                .iter()
                .any(|(name, value)| name == "x-role" && value == "owner");
            if req.method == "POST" && url.ends_with("/api/orders") {
                Some((
                    201,
                    "application/json".to_string(),
                    br#"{"id":701,"title":"thing"}"#.to_vec(),
                ))
            } else if req.method == "GET" && url.ends_with("/api/orders/701") {
                Some((
                    200,
                    "application/json".to_string(),
                    br#"{"id":701,"title":"thing"}"#.to_vec(),
                ))
            } else if owner {
                Some((404, "text/plain".to_string(), b"no".to_vec()))
            } else {
                Some((403, "text/plain".to_string(), b"forbidden".to_vec()))
            }
        });

        let routes = vec![Route {
            host: "a.test".to_string(),
            url: "https://a.test/api/orders".to_string(),
            method: "POST".to_string(),
            status_code: 200,
            unverified: false,
        }];
        let observed = ObservedValues::new();
        let shapes = BTreeMap::new();
        let types = BTreeMap::new();
        let context = SweepContext {
            auth_headers: &[("x-role".to_string(), "owner".to_string())],
            second_headers: &[("x-role".to_string(), "other".to_string())],
            second_identity: SECONDARY_IDENTITY,
            observed: &observed,
            body_shapes: &shapes,
            body_types: &types,
        };

        let (rows, stats) = create_read_sweep(&routes, &context, &mut *request);
        assert_eq!(stats.attempts, 1);
        assert_eq!(stats.confirmed, 1);
        assert_eq!(stats.walls, 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verdict, CONFIRMED_IDOR);
        assert_eq!(rows[0].method, "POST→GET");
        assert_eq!(rows[0].url, "https://a.test/api/orders/701");
        assert_eq!(rows[0].second_id, SECONDARY_IDENTITY);
    }

    #[test]
    fn the_sweep_counts_a_wall_without_inventing_a_row() {
        let mut request = request_for(|req: &ReplayRequest<'_>| {
            let owner = req
                .headers
                .iter()
                .any(|(name, value)| name == "x-role" && value == "owner");
            if req.method == "POST" {
                Some((201, "application/json".to_string(), br#"{"id":9}"#.to_vec()))
            } else if owner {
                Some((200, "application/json".to_string(), br#"{"id":9}"#.to_vec()))
            } else {
                Some((403, "text/plain".to_string(), b"forbidden".to_vec()))
            }
        });

        let routes = vec![Route {
            host: "a.test".to_string(),
            url: "https://a.test/api/orders".to_string(),
            method: "POST".to_string(),
            status_code: 200,
            unverified: false,
        }];
        let observed = ObservedValues::new();
        let shapes = BTreeMap::new();
        let types = BTreeMap::new();
        let context = SweepContext {
            auth_headers: &[("x-role".to_string(), "owner".to_string())],
            second_headers: &[("x-role".to_string(), "other".to_string())],
            second_identity: SECONDARY_IDENTITY,
            observed: &observed,
            body_shapes: &shapes,
            body_types: &types,
        };

        let (rows, stats) = create_read_sweep(&routes, &context, &mut *request);
        assert_eq!(stats.attempts, 1);
        assert_eq!(stats.walls, 1);
        assert_eq!(stats.confirmed, 0);
        assert!(rows.is_empty(), "a wall is not a finding");
    }

    #[test]
    fn a_creation_without_an_identifier_is_a_silent_counted_attempt() {
        let mut request = request_for(|_: &ReplayRequest<'_>| {
            Some((
                201,
                "application/json".to_string(),
                br#"{"ok":true}"#.to_vec(),
            ))
        });
        let routes = vec![Route {
            host: "a.test".to_string(),
            url: "https://a.test/api/orders".to_string(),
            method: "POST".to_string(),
            status_code: 200,
            unverified: false,
        }];
        let observed = ObservedValues::new();
        let shapes = BTreeMap::new();
        let types = BTreeMap::new();
        let context = SweepContext {
            auth_headers: &[("x-role".to_string(), "owner".to_string())],
            second_headers: &[],
            second_identity: UNAUTHENTICATED,
            observed: &observed,
            body_shapes: &shapes,
            body_types: &types,
        };

        let (rows, stats) = create_read_sweep(&routes, &context, &mut *request);
        assert_eq!(stats.attempts, 1);
        assert_eq!(stats.confirmed, 0);
        assert!(rows.is_empty());
    }
}
