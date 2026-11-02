//! Turning bytes the pipeline already holds into labelled findings.
//!
//! Ported from `internal/signals`. It is a leaf: it takes response headers, a body or a
//! URL and says what is notable about it, without issuing a request. Nothing here
//! exploits anything — a finding is a fact plus one sentence, and the sharpest thing the
//! active half does is send a canary parameter and observe whether it comes back.
//!
//! **Port scope.** This is the passive half: header, cookie, JWT, JavaScript, leak,
//! OpenAPI, GraphQL, WAF and blast-radius analysis. The active confirmers
//! (`ConfirmReflection`, `ConfirmRedirect`, `ConfirmMiddlewareBypass`, `ConfirmCORS`,
//! `ConfirmCache`) take an HTTP client whose caps the caller enforces; they land with the
//! runner, which is the only caller and the place the GET-only rules live.

use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

pub const KIND_HEADER: &str = "header";
pub const KIND_COOKIE: &str = "cookie";
pub const KIND_JWT: &str = "jwt";
pub const KIND_DOM_SINK: &str = "dom_sink";
pub const KIND_POST_MESSAGE: &str = "postmessage";
pub const KIND_PROTO: &str = "proto";
pub const KIND_REFLECT: &str = "reflect";
pub const KIND_REDIRECT: &str = "redirect";
pub const KIND_CORS: &str = "cors";
pub const KIND_CACHE: &str = "cache";
pub const KIND_MIDDLEWARE: &str = "middleware_bypass";
pub const KIND_LEAK: &str = "leak";
pub const KIND_OPENAPI: &str = "openapi";
pub const KIND_GRAPHQL: &str = "graphql";
pub const KIND_WAF: &str = "waf";
pub const KIND_DELTA: &str = "delta";
pub const KIND_BLAST: &str = "blast";

pub const SEV_INFO: &str = "info";
pub const SEV_LOW: &str = "low";
pub const SEV_MEDIUM: &str = "medium";
pub const SEV_HIGH: &str = "high";

/// One observation. `score` is filled by [`score`]; everything else is set by the
/// analyzer. `url` is the exact URL the evidence came from — and for an active finding,
/// the exact request that was sent, which is what the report renders as proof.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub kind: String,
    pub severity: String,
    pub score: i64,
    pub host: String,
    pub url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub param: String,
    pub evidence: String,
    pub detail: String,
}

impl Finding {
    fn new(
        kind: &str,
        severity: &str,
        host: &str,
        url: &str,
        evidence: String,
        detail: &str,
    ) -> Self {
        Self {
            kind: kind.to_string(),
            severity: severity.to_string(),
            score: 0,
            host: host.to_string(),
            url: url.to_string(),
            param: String::new(),
            evidence,
            detail: detail.to_string(),
        }
    }
}

/// Response headers as the analyzer sees them: name/value pairs, case-insensitive lookup.
///
/// Go hands these analyzers an `http.Header`. A map would lose the original order and a
/// typed struct would lock the crate to one HTTP implementation; a pair list is what the
/// crawler already produces and what the wire carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(Vec<(String, String)>);

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, name: &str, value: &str) {
        self.0.push((name.to_string(), value.to_string()));
    }

    pub fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        Self(pairs)
    }

    /// The first value for `name`, as Go's `Header.Get` returns.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn has_prefix(&self, prefix: &str) -> bool {
        self.0.iter().any(|(name, _)| name.starts_with(prefix))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Collapse host-level findings (kind `header`) to one row per (kind, host, evidence).
///
/// A missing CSP is a fact about the host, not about every URL it serves: the estate
/// recorded 122,795 rows for 10,743 facts (91% repetition). The first occurrence is kept
/// and its URL is the evidence. `seen` is caller-owned and shared across concurrent
/// callbacks, exactly as on the Go side.
pub fn dedupe_host_findings(found: Vec<Finding>, seen: &mut HashMap<String, ()>) -> Vec<Finding> {
    let mut out = Vec::with_capacity(found.len());
    for finding in found {
        if finding.kind == KIND_HEADER {
            let key = format!(
                "{}\0{}\0{}",
                finding.kind,
                finding.host.to_lowercase(),
                finding.evidence
            );
            if seen.insert(key, ()).is_some() {
                continue;
            }
        }
        out.push(finding);
    }
    out
}

/// The scorer's starting value for a severity.
pub fn base_score(severity: &str) -> i64 {
    match severity {
        SEV_HIGH => 80,
        SEV_MEDIUM => 50,
        SEV_LOW => 20,
        _ => 5,
    }
}

/// Fill in every finding's score, in place.
///
/// The base is the severity; a finding that is both confirmed and directly exploitable
/// earns fifteen more. A low-severity reflect (text context) gets no bonus, and the total
/// is capped at 100.
pub fn score(findings: &mut [Finding]) {
    for finding in findings.iter_mut() {
        let mut value = base_score(&finding.severity);
        match finding.kind.as_str() {
            KIND_REDIRECT | KIND_LEAK | KIND_MIDDLEWARE => value += 15,
            KIND_REFLECT | KIND_CORS if finding.severity == SEV_HIGH => value += 15,
            _ => {}
        }
        finding.score = value.min(100);
    }
}

/// Strongest first: score, then severity, then kind.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then(base_score(&right.severity).cmp(&base_score(&left.severity)))
            .then(left.kind.cmp(&right.kind))
    });
}

/// The host of a URL, tolerating a raw hostname or an empty string.
pub fn host_of(raw_url: &str) -> String {
    let after_scheme = match raw_url.split_once("://") {
        Some((_, rest)) => rest,
        None => raw_url.trim_start_matches('/'),
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.split(':').next().unwrap_or_default();
    host.to_string()
}

fn url_allows_hsts(raw_url: &str) -> bool {
    raw_url.starts_with("https://")
}

fn header_is(headers: &Headers, name: &str) -> bool {
    headers.get(name).is_some_and(|value| !value.is_empty())
}

/// Flag the security headers a response is missing. It reads a response already fetched,
/// so it costs nothing.
pub fn analyze_headers(headers: &Headers, raw_url: &str) -> Vec<Finding> {
    if headers.is_empty() {
        return Vec::new();
    }
    let host = host_of(raw_url);
    let mut out = Vec::new();

    let csp = headers.get("Content-Security-Policy").unwrap_or("");
    if csp.is_empty() {
        out.push(Finding::new(
            KIND_HEADER,
            SEV_LOW,
            &host,
            raw_url,
            "Content-Security-Policy: (absent)".into(),
            "No CSP: any script the app reflects or injects is free to run.",
        ));
    }
    if url_allows_hsts(raw_url) && !header_is(headers, "Strict-Transport-Security") {
        out.push(Finding::new(
            KIND_HEADER,
            SEV_LOW,
            &host,
            raw_url,
            "Strict-Transport-Security: (absent)".into(),
            "No HSTS: a downgrade to plain HTTP is not prevented.",
        ));
    }
    if !header_is(headers, "X-Content-Type-Options") {
        out.push(Finding::new(
            KIND_HEADER,
            SEV_INFO,
            &host,
            raw_url,
            "X-Content-Type-Options: (absent)".into(),
            "MIME sniffing is not disabled; a text response may be treated as script.",
        ));
    }
    if !header_is(headers, "X-Frame-Options") && !csp.to_lowercase().contains("frame-ancestors") {
        out.push(Finding::new(
            KIND_HEADER,
            SEV_LOW,
            &host,
            raw_url,
            "X-Frame-Options: (absent) and CSP has no frame-ancestors".into(),
            "The page can be framed, which enables clickjacking.",
        ));
    }
    out
}

/// Whether a cookie name looks like it carries a session or token.
pub fn session_like(name: &str) -> bool {
    match name {
        "sid" | "jsessionid" | "phpsessid" | "asp.net_sessionid" | "connect.sid" | "session"
        | "auth" | "token" | "jwt" | "access_token" | "refresh_token" | "auth_token" => {
            return true
        }
        _ => {}
    }
    ["session", "auth", "token", "jwt"]
        .iter()
        .any(|fragment| name.contains(fragment))
}

struct Cookie {
    name: String,
    secure: bool,
    http_only: bool,
    same_site_set: bool,
}

/// The first attribute name of a Set-Cookie value, parsed the way Go's reader does for
/// the four attributes this analyzer looks at.
fn parse_cookie(raw: &str) -> Option<Cookie> {
    let mut parts = raw.split(';');
    let pair = parts.next()?.trim();
    let (name, _) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut cookie = Cookie {
        name: name.to_string(),
        secure: false,
        http_only: false,
        same_site_set: false,
    };
    for attribute in parts {
        match attribute.trim().split_once('=') {
            Some((key, _)) => {
                if key.trim().eq_ignore_ascii_case("samesite") {
                    cookie.same_site_set = true;
                }
            }
            None => match attribute.trim().to_lowercase().as_str() {
                "secure" => cookie.secure = true,
                "httponly" => cookie.http_only = true,
                _ => {}
            },
        }
    }
    Some(cookie)
}

/// Flag session-looking cookies missing Secure, HttpOnly or SameSite.
pub fn analyze_cookies(headers: &Headers, raw_url: &str) -> Vec<Finding> {
    if headers.is_empty() {
        return Vec::new();
    }
    let host = host_of(raw_url);
    let mut out = Vec::new();
    for (_, raw) in headers
        .0
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("Set-Cookie"))
    {
        let Some(cookie) = parse_cookie(raw) else {
            continue;
        };
        if !session_like(&cookie.name.to_lowercase()) {
            continue;
        }

        let mut weak = Vec::new();
        if !cookie.secure {
            weak.push("Secure");
        }
        if !cookie.http_only {
            weak.push("HttpOnly");
        }
        if !weak.is_empty() {
            out.push(Finding {
                kind: KIND_COOKIE.into(),
                severity: SEV_MEDIUM.into(),
                score: 0,
                host: host.clone(),
                url: raw_url.to_string(),
                param: cookie.name.clone(),
                evidence: format!(
                    "Set-Cookie: {}=… ({} missing)",
                    cookie.name,
                    weak.join(", ")
                ),
                detail: format!("Session-looking cookie without {}.", weak.join(" and ")),
            });
        }
        if !cookie.same_site_set {
            out.push(Finding {
                kind: KIND_COOKIE.into(),
                severity: SEV_LOW.into(),
                score: 0,
                host: host.clone(),
                url: raw_url.to_string(),
                param: cookie.name.clone(),
                evidence: format!("Set-Cookie: {}=… (SameSite unset)", cookie.name),
                detail: "No SameSite attribute: the cookie is attached to cross-site requests."
                    .into(),
            });
        }
    }
    out
}

#[allow(clippy::expect_used)]
fn jwt_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*").expect("jwt")
    })
}

#[allow(clippy::expect_used)]
fn sensitive_claim_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)password|secret|ssn|card").expect("claim"))
}

/// Decode a JWT without verifying its signature and report the structural weaknesses
/// worth knowing. It never attempts to crack the signing secret.
pub fn analyze_jwt(value: &str, source_url: &str) -> Vec<Finding> {
    let mut token = value.trim().to_string();
    if !jwt_re().is_match(&token) {
        match jwt_re().find(&token) {
            Some(found) => token = found.as_str().to_string(),
            None => return Vec::new(),
        }
    }
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if parts.len() != 3 {
        return Vec::new();
    }
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let Ok(header_raw) = engine.decode(parts[0]) else {
        return Vec::new();
    };
    let Ok(header) = serde_json::from_slice::<Value>(&header_raw) else {
        return Vec::new();
    };
    let algorithm = header["alg"].as_str().unwrap_or("").to_string();
    let host = host_of(source_url);
    let mut out = Vec::new();
    let lowered = algorithm.to_lowercase();

    if lowered == "none" || (lowered.is_empty() && parts[2].is_empty()) {
        out.push(Finding::new(
            KIND_JWT,
            SEV_HIGH,
            &host,
            source_url,
            format!("alg={algorithm}"),
            "JWT is unsigned (alg none): the claims are not authenticated and can be rewritten by anyone.",
        ));
    } else if parts[2].is_empty() {
        out.push(Finding::new(
            KIND_JWT,
            SEV_HIGH,
            &host,
            source_url,
            format!("alg={algorithm}, signature: (empty)"),
            "JWT carries no signature despite declaring an algorithm.",
        ));
    } else if lowered == "hs256" {
        out.push(Finding::new(
            KIND_JWT,
            SEV_LOW,
            &host,
            source_url,
            "alg=HS256".into(),
            "HS256 JWT: forgeable if the signing secret is guessable. The secret is not cracked here.",
        ));
    }

    if let Ok(payload) = engine.decode(parts[1]) {
        if let Ok(claims) = serde_json::from_slice::<serde_json::Map<String, Value>>(&payload) {
            match claims.get("exp") {
                None | Some(Value::Null) => out.push(Finding::new(
                    KIND_JWT,
                    SEV_MEDIUM,
                    &host,
                    source_url,
                    "exp: (absent)".into(),
                    "Token carries no expiry, so it stays valid until the signing key rotates.",
                )),
                Some(raw) => {
                    if let Some(exp) = numeric_claim(raw) {
                        if exp > now_unix() + 30 * 24 * 60 * 60 {
                            out.push(Finding::new(
                                KIND_JWT,
                                SEV_MEDIUM,
                                &host,
                                source_url,
                                format!("exp={}", rfc3339_utc(exp)),
                                "Token expires more than 30 days out.",
                            ));
                        }
                    }
                }
            }
            for claim in claims.keys() {
                if sensitive_claim_re().is_match(claim) {
                    out.push(Finding::new(
                        KIND_JWT,
                        SEV_MEDIUM,
                        &host,
                        source_url,
                        format!("claim: {claim}"),
                        "JWT payload carries a sensitive-looking claim; a token is readable by anyone who holds it.",
                    ));
                }
            }
        }
    }
    out
}

/// Read an `exp` claim, which may be a JSON number or a string.
fn numeric_claim(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Epoch seconds as `YYYY-MM-DDTHH:MM:SSZ` — Go's `Format(time.RFC3339)` for a Unix time.
fn rfc3339_utc(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let seconds_of_day = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

/// Howard Hinnant's days-to-civil conversion, valid for the whole range SQLite stores.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[allow(clippy::expect_used)]
fn dom_sink_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|insertAdjacentHTML|eval\s*\(|new\s+Function)")
            .expect("dom sink")
    })
}

#[allow(clippy::expect_used)]
fn jquery_sink_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\.(html|append|prepend|after|before|replaceWith|wrap)\s*\(")
            .expect("jquery")
    })
}

#[allow(clippy::expect_used)]
fn attr_sink_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(setAttribute|setAttributeNS|\.attr)\s*\(").expect("attr"))
}

#[allow(clippy::expect_used)]
fn nav_sink_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(location\s*\.\s*(href|assign|replace)\s*[=(]|window\s*\.\s*location\s*=|document\s*\.\s*location\s*=|window\s*\.\s*open\s*\(|srcdoc\s*=)")
            .expect("nav")
    })
}

#[allow(clippy::expect_used)]
fn post_message_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"addEventListener\s*\(\s*["']message["']"#).expect("postmessage")
    })
}

#[allow(clippy::expect_used)]
fn merge_call_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(merge|extend|defaults|assign)[A-Za-z]*\s*\(").expect("merge")
    })
}

#[allow(clippy::expect_used)]
fn runtime_context_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(webpackHotUpdate|webpack-dev-server|webpack/hot|hot-update|__webpack_require__\.hmr)")
            .expect("runtime")
    })
}

const RUNTIME_CONTEXT_NOTE: &str = " (webpack runtime/HMR context — demoted)";
const MAX_DOM_SINKS_PER_BODY: usize = 30;

/// Whether `index` sits inside bundler runtime/HMR plumbing: a marker within 500 bytes
/// on either side. Runtime code is bundled into application chunks, so the filename says
/// nothing — the context does.
fn runtime_context_at(body: &str, index: usize) -> bool {
    let start = index.saturating_sub(500);
    let end = (index + 500).min(body.len());
    body.get(start..end)
        .is_some_and(|window| runtime_context_re().is_match(window))
}

/// The trimmed source line containing a byte offset, bounded to 200 bytes.
fn line_at(body: &str, index: usize) -> String {
    let start = body[..index.min(body.len())]
        .rfind('\n')
        .map(|position| position + 1)
        .unwrap_or(0);
    let end = body[index.min(body.len())..]
        .find('\n')
        .map(|position| position + index.min(body.len()))
        .unwrap_or(body.len());
    let line = body.get(start..end).unwrap_or("").trim().to_string();
    if line.len() > 200 {
        line.chars().take(200).collect()
    } else {
        line
    }
}

/// Read a JS body already in hand: DOM sinks, an origin-unchecked message listener, and
/// prototype-pollution shapes. It is a source scan — nothing is executed, and a hit means
/// the pattern exists, not that it is reachable. Hits in bundler runtime plumbing are
/// demoted one tier but stay visible with a context note.
pub fn analyze_js(source_url: &str, body: &str) -> Vec<Finding> {
    if body.is_empty() {
        return Vec::new();
    }
    let host = host_of(source_url);
    let mut out = Vec::new();

    let add_sink = |index: usize, detail: &str, out: &mut Vec<Finding>| {
        let mut finding = Finding::new(
            KIND_DOM_SINK,
            SEV_LOW,
            &host,
            source_url,
            line_at(body, index),
            detail,
        );
        if runtime_context_at(body, index) {
            finding.severity = SEV_INFO.to_string();
            finding.detail.push_str(RUNTIME_CONTEXT_NOTE);
        }
        out.push(finding);
    };

    for found in dom_sink_re().find_iter(body).take(MAX_DOM_SINKS_PER_BODY) {
        add_sink(
            found.start(),
            "Sink that turns data into markup or code; whether it is reachable is not established here.",
            &mut out,
        );
    }
    for (regex, detail) in [
        (
            jquery_sink_re(),
            "jQuery markup sink: a string argument is parsed as HTML or inserted into the DOM.",
        ),
        (
            attr_sink_re(),
            "Attribute sink: a dynamic value can become an event handler or a URL attribute.",
        ),
        (
            nav_sink_re(),
            "Navigation sink: a dynamic value can send the browser to a javascript:/data: URL.",
        ),
    ] {
        for found in regex.find_iter(body).take(10) {
            add_sink(found.start(), detail, &mut out);
        }
    }

    for found in post_message_re().find_iter(body).take(8) {
        let window = body
            .get(found.end()..)
            .map(|rest| &rest[..rest.len().min(400)])
            .unwrap_or("");
        if !window.contains("origin") {
            let mut finding = Finding::new(
                KIND_POST_MESSAGE,
                SEV_MEDIUM,
                &host,
                source_url,
                line_at(body, found.start()),
                "message listener with no origin check in the following 400 bytes: any window can post to it.",
            );
            if runtime_context_at(body, found.start()) {
                finding.severity = SEV_LOW.to_string();
                finding.detail.push_str(RUNTIME_CONTEXT_NOTE);
            }
            out.push(finding);
        }
    }

    for found in merge_call_re().find_iter(body).take(8) {
        let window = body
            .get(found.start()..)
            .map(|rest| &rest[..rest.len().min(240)])
            .unwrap_or("");
        if window.contains("__proto__") || window.contains("constructor") {
            let mut finding = Finding::new(
                KIND_PROTO,
                SEV_LOW,
                &host,
                source_url,
                line_at(body, found.start()),
                "Deep-merge call near a __proto__ or constructor walk: classic prototype-pollution shape.",
            );
            if runtime_context_at(body, found.start()) {
                finding.severity = SEV_INFO.to_string();
                finding.detail.push_str(RUNTIME_CONTEXT_NOTE);
            }
            out.push(finding);
        }
    }

    out
}

/// Paths whose presence is itself the finding: they are not meant to be served. Only URLs
/// the crawl already stored are classified — no new probe path.
const LEAK_PATHS: [&str; 6] = [
    "/.env",
    "/.git/head",
    "/.git/config",
    "/.ds_store",
    "/server-status",
    "/server-info",
];

/// Report URLs whose path is a well-known exposed file, and source maps that carry
/// embedded sources, from a body already fetched.
pub fn classify_leak(raw_url: &str, body: &str) -> Vec<Finding> {
    let path = url_path(raw_url).to_lowercase();
    let host = host_of(raw_url);

    for leak in LEAK_PATHS {
        if path.ends_with(leak) {
            return vec![Finding::new(
                KIND_LEAK,
                SEV_HIGH,
                &host,
                raw_url,
                first_line(body, 160),
                &format!("Well-known sensitive file served over HTTP: {leak}."),
            )];
        }
    }
    if path.ends_with(".map") && body.contains("sourcesContent") {
        return vec![Finding::new(
            KIND_LEAK,
            SEV_HIGH,
            &host,
            raw_url,
            "sourcesContent present in source map".into(),
            "Source map ships original sources, so unminified code and its comments are public.",
        )];
    }
    Vec::new()
}

/// The path component of a URL, without the query or fragment.
fn url_path(raw_url: &str) -> String {
    let after_scheme = match raw_url.split_once("://") {
        Some((_, rest)) => rest,
        None => raw_url,
    };
    let after_authority = match after_scheme.find('/') {
        Some(index) => &after_scheme[index..],
        None => "/",
    };
    after_authority
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .to_string()
}

/// The first non-empty line, trimmed and bounded.
fn first_line(body: &str, max: usize) -> String {
    for line in body.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        return line.chars().take(max).collect();
    }
    String::new()
}

/// One document's inventory is bounded: a hostile specification must not become the
/// report.
const MAX_OPENAPI_FINDINGS: usize = 200;
const HTTP_METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];

/// Read a document already fetched and, when it declares itself OpenAPI or Swagger and
/// carries paths, emit one finding per path + method + parameter name.
///
/// The document is parsed as JSON only: a YAML specification does not parse and is
/// skipped, which the Go side does too.
pub fn parse_openapi(raw_url: &str, body: &[u8]) -> Vec<Finding> {
    // Cheap pre-filter: this runs against every fetched body, and the vast majority are
    // neither JSON nor a specification.
    if !contains(body, b"openapi") && !contains(body, b"swagger") {
        return Vec::new();
    }
    let Ok(document) = serde_json::from_slice::<Value>(body) else {
        return Vec::new();
    };
    if document.get("openapi").is_none() && document.get("swagger").is_none() {
        return Vec::new();
    }
    let Some(paths) = document.get("paths").and_then(Value::as_object) else {
        return Vec::new();
    };

    let host = host_of(raw_url);
    let shared: Vec<String> = document
        .get("parameters")
        .and_then(Value::as_array)
        .map(|parameters| parameter_names(parameters))
        .unwrap_or_default();

    let mut out = Vec::with_capacity(32);
    // BTreeMap order, not Go's random map order: a cap that depends on iteration order is
    // a cap that changes between runs.
    let ordered: BTreeMap<&String, &Value> = paths.iter().collect();
    for (path, item) in ordered {
        let Some(operations) = item.as_object() else {
            continue;
        };
        let ordered_ops: BTreeMap<&String, &Value> = operations.iter().collect();
        for (method, operation) in ordered_ops {
            let method_lower = method.to_lowercase();
            if !HTTP_METHODS.contains(&method_lower.as_str()) {
                continue;
            }
            let mut names = operation
                .get("parameters")
                .and_then(Value::as_array)
                .map(|parameters| parameter_names(parameters))
                .unwrap_or_default();
            names.extend(shared.iter().cloned());

            if names.is_empty() {
                out.push(openapi_finding(&host, raw_url, method, path, ""));
            }
            for name in &names {
                out.push(openapi_finding(&host, raw_url, method, path, name));
            }
            if out.len() >= MAX_OPENAPI_FINDINGS {
                out.truncate(MAX_OPENAPI_FINDINGS);
                return out;
            }
        }
    }
    out
}

fn parameter_names(parameters: &[Value]) -> Vec<String> {
    parameters
        .iter()
        .filter_map(|parameter| parameter.get("name").and_then(Value::as_str))
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

fn openapi_finding(host: &str, raw_url: &str, method: &str, path: &str, param: &str) -> Finding {
    let mut evidence = format!("{} {path}", method.to_uppercase());
    if !param.is_empty() {
        evidence.push_str(&format!(" ({param})"));
    }
    Finding {
        kind: KIND_OPENAPI.into(),
        severity: SEV_INFO.into(),
        score: 0,
        host: host.to_string(),
        url: raw_url.to_string(),
        param: param.to_string(),
        evidence,
        detail: "Declared API surface from a live specification document.".into(),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[allow(clippy::expect_used)]
fn sensitive_field_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)user|admin|password|token|email").expect("field"))
}

const MAX_GRAPHQL_FINDINGS: usize = 100;

/// Read an introspection result already in hand and report sensitive-sounding types and
/// fields. It asks nothing new: no query, no depth, no batching.
pub fn analyze_graphql(source_url: &str, introspection: &[u8]) -> Vec<Finding> {
    if introspection.is_empty() {
        return Vec::new();
    }
    let Ok(document) = serde_json::from_slice::<Value>(introspection) else {
        return Vec::new();
    };
    let Some(schema) = find_schema(&document) else {
        return Vec::new();
    };
    let host = host_of(source_url);
    let mut out = Vec::new();

    let Some(types) = schema.get("types").and_then(Value::as_array) else {
        return Vec::new();
    };
    for node in types {
        let Some(object) = node.as_object() else {
            continue;
        };
        let type_name = object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !type_name.is_empty() && sensitive_field_re().is_match(type_name) {
            out.push(Finding::new(
                KIND_GRAPHQL,
                SEV_INFO,
                &host,
                source_url,
                format!("type {type_name}"),
                "Introspected type with a sensitive-sounding name.",
            ));
            if out.len() >= MAX_GRAPHQL_FINDINGS {
                out.truncate(MAX_GRAPHQL_FINDINGS);
                return out;
            }
        }
        let Some(fields) = object.get("fields").and_then(Value::as_array) else {
            continue;
        };
        for field in fields {
            let Some(field_object) = field.as_object() else {
                continue;
            };
            let field_name = field_object
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if field_name.is_empty() || !sensitive_field_re().is_match(field_name) {
                continue;
            }
            out.push(Finding::new(
                KIND_GRAPHQL,
                SEV_INFO,
                &host,
                source_url,
                format!("{type_name}.{field_name}"),
                "Introspected field with a sensitive-sounding name.",
            ));
            if out.len() >= MAX_GRAPHQL_FINDINGS {
                out.truncate(MAX_GRAPHQL_FINDINGS);
                return out;
            }
        }
    }
    out
}

/// `__schema` sits under `data` on a standard response and at the top level in a raw
/// introspection document.
fn find_schema(document: &Value) -> Option<&Value> {
    if let Some(schema) = document.get("__schema") {
        return Some(schema);
    }
    document.get("data").and_then(|data| data.get("__schema"))
}

/// Name the edge vendor from headers already present. It reports what is in front of the
/// host; it does not attempt to slip past it.
pub fn fingerprint_waf(headers: &Headers, host: &str) -> Vec<Finding> {
    if headers.is_empty() {
        return Vec::new();
    }
    let server = headers.get("Server").unwrap_or("");
    let server_lower = server.to_lowercase();

    let vendor = if header_is(headers, "CF-Ray") || server_lower.contains("cloudflare") {
        "Cloudflare"
    } else if header_is(headers, "X-Sucuri-ID") {
        "Sucuri"
    } else if headers.has_prefix("X-Akamai-") || server.contains("Akamai") {
        "Akamai"
    } else if header_is(headers, "X-Amz-Cf-Id") {
        "AWS CloudFront"
    } else if headers.has_prefix("X-Cdn") || header_is(headers, "X-Cache") {
        "generic CDN"
    } else if server_lower.contains("cloudfront") {
        "AWS CloudFront"
    } else {
        return Vec::new();
    };

    vec![Finding::new(
        KIND_WAF,
        SEV_INFO,
        host,
        "",
        format!("server: {server}"),
        &format!("{vendor} is in front of this host; its rate-limiting rules will shape the scan."),
    )]
}

/// What a working credential of each class reaches. These are static capability notes,
/// not live checks: the only calls made to a provider remain the ones the opt-in verify
/// pass already makes.
fn blast_notes() -> &'static [(&'static str, &'static str)] {
    &[
        ("github_token", "GitHub API: repositories the token's owner can read, and organisation membership depending on scope."),
        ("github_oauth", "GitHub OAuth: acts as the authorising user within the granted scopes."),
        ("gitlab_token", "GitLab API: projects and groups within the token's scopes."),
        ("aws_access_key_id", "AWS: IAM-dependent. Enumerate the identity's permissions with STS GetCallerIdentity."),
        ("aws_secret_access_key", "AWS: half of an access pair; alone it authenticates nothing."),
        ("stripe_secret_key", "Stripe: full account API, including charges and payouts."),
        ("stripe_publishable_key", "Stripe publishable key: intended for the browser, no privileged API access."),
        ("slack_token", "Slack: workspace API within the granted scopes, including channels and users."),
        ("slack_webhook", "Slack: can post into the bound channel."),
        ("google_api_key", "Google Cloud: whichever APIs the key is enabled for."),
        ("openai_api_key", "OpenAI: account API, including usage and billing visibility."),
        ("anthropic_api_key", "Anthropic: account API within the key's workspace."),
        ("twilio_api_key", "Twilio: account-scoped API for the SID the key belongs to."),
        ("sendgrid_api_key", "SendGrid: mail send and account API within the key's permissions."),
        ("npm_token", "npm: registry identity, including publish rights to packages the user owns."),
        ("shopify_access_token", "Shopify: Admin API for the shop the token is scoped to."),
        ("database_url", "Database: a reachable connection string is only reachability until credentials are tried."),
    ]
}

/// One static note describing what a credential class can reach. No network call.
pub fn blast_radius(secret_type: &str, value: &str, source_url: &str) -> Vec<Finding> {
    let Some((_, note)) = blast_notes()
        .iter()
        .find(|(known, _)| *known == secret_type)
    else {
        return Vec::new();
    };
    vec![Finding {
        kind: KIND_BLAST.into(),
        severity: SEV_LOW.into(),
        score: 0,
        host: host_of(source_url),
        url: source_url.to_string(),
        param: String::new(),
        evidence: value.to_string(),
        detail: note.to_string(),
    }]
}

/// A small pool of realistic browsers. One host always sees the same agent, so a WAF's
/// per-agent tuning stays stable across requests, while different hosts do not all
/// arrive behind one string.
const USER_AGENTS: [&str; 6] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
];

/// An agent chosen deterministically from the host, so the same host always gets the same
/// one.
pub fn user_agent_for_host(host: &str) -> &'static str {
    if host.is_empty() {
        return USER_AGENTS[0];
    }
    let mut hash: u32 = 2_166_136_261;
    for byte in host.to_lowercase().bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    USER_AGENTS[(hash as usize) % USER_AGENTS.len()]
}

/// A harmless marker, "jsscan" plus eight hex characters, unique per request. It is a
/// string, never a script, SQL or template payload.
pub fn new_canary() -> String {
    format!("jsscan{}", random_hex(8))
}

/// `n` random hex characters, from the OS entropy pool; a fixed marker when it is
/// unavailable, so the caller always has a string.
pub fn random_hex(n: usize) -> String {
    let bytes = n.div_ceil(2);
    let mut buffer = vec![0u8; bytes];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut source| std::io::Read::read_exact(&mut source, &mut buffer))
        .is_err()
    {
        return "0".repeat(n);
    }
    let encoded: String = buffer.iter().map(|byte| format!("{byte:02x}")).collect();
    encoded[..n].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> Headers {
        let mut headers = Headers::new();
        headers.set(name, value);
        headers
    }

    fn of_kind<'a>(findings: &'a [Finding], kind: &str) -> Vec<&'a Finding> {
        findings
            .iter()
            .filter(|finding| finding.kind == kind)
            .collect()
    }

    #[test]
    fn headers_flag_missing_csp_and_respect_present_ones() {
        let found = analyze_headers(&header("Content-Type", "text/html"), "https://a.example/");
        assert!(!found.is_empty());
        assert!(found.iter().all(|f| f.kind == KIND_HEADER));
        assert!(found.iter().all(|f| f.host == "a.example"));
        assert!(found
            .iter()
            .any(|f| f.evidence.contains("Content-Security-Policy")));

        let mut good = Headers::new();
        good.set(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'",
        );
        good.set("Strict-Transport-Security", "max-age=63072000");
        good.set("X-Content-Type-Options", "nosniff");
        good.set("X-Frame-Options", "DENY");
        assert!(!analyze_headers(&good, "https://a.example/")
            .iter()
            .any(|f| f.evidence.contains("Content-Security-Policy")));
    }

    #[test]
    fn session_cookies_without_httponly_are_medium() {
        let found = analyze_cookies(
            &header("Set-Cookie", "session=abc123; Path=/; Secure"),
            "https://a.example/",
        );
        assert!(!found.is_empty());
        assert!(found.iter().all(|f| f.kind == KIND_COOKIE));
        assert!(found.iter().all(|f| f.param == "session"));
        assert!(found
            .iter()
            .any(|f| f.severity == SEV_MEDIUM && f.evidence.contains("HttpOnly")));

        let theme = analyze_cookies(
            &header("Set-Cookie", "theme=dark; Path=/"),
            "https://a.example/",
        );
        assert!(theme.is_empty(), "a non-session cookie is not a finding");
    }

    #[test]
    fn an_unsigned_jwt_is_high_and_a_non_jwt_is_ignored() {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let token = format!(
            "{}.{}.",
            engine.encode(br#"{"alg":"none","typ":"JWT"}"#),
            engine.encode(br#"{"sub":"1"}"#)
        );
        let found = analyze_jwt(&token, "https://a.example/app.js");
        assert!(!found.is_empty());
        assert!(found.iter().all(|f| f.kind == KIND_JWT));
        assert!(found
            .iter()
            .any(|f| f.severity == SEV_HIGH && f.evidence.contains("alg=none")));
        assert!(analyze_jwt("not.a.jwt", "https://a.example/").is_empty());
    }

    #[test]
    fn dom_sinks_and_origin_unchecked_listeners_are_found() {
        let js = "function render(x){ el.innerHTML = x; }\n\
                  window.addEventListener(\"message\", function(e){ handle(e.data); });\n";
        let found = analyze_js("https://a.example/app.js", js);
        assert!(!of_kind(&found, KIND_DOM_SINK).is_empty());
        assert!(!of_kind(&found, KIND_POST_MESSAGE).is_empty());

        let safe = "window.addEventListener(\"message\", function(e){ if (e.origin !== 'https://ok.example') return; });\n";
        assert!(of_kind(
            &analyze_js("https://a.example/app.js", safe),
            KIND_POST_MESSAGE
        )
        .is_empty());
    }

    #[test]
    fn runtime_context_demotes_sinks_proto_and_listeners() {
        let runtime = "function webpackHotUpdate(id,moreModules){return id}\
                       window.addEventListener(\"message\",function(ev){applyPayload(ev.data)})";
        let found = analyze_js("https://example.com/static/js/main.abc.js", runtime);
        let messages = of_kind(&found, KIND_POST_MESSAGE);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].severity, SEV_LOW);
        assert!(messages[0].detail.contains("demoted"));

        let body = "var hmr = function(){ return webpackHotUpdate }\
                    node.innerHTML = data; mergeDeep(target, __proto__)";
        let found = analyze_js("https://example.com/static/js/chunk.abc.js", body);
        let sinks = of_kind(&found, KIND_DOM_SINK);
        assert_eq!(sinks.len(), 1);
        assert_eq!(sinks[0].severity, SEV_INFO);
        let protos = of_kind(&found, KIND_PROTO);
        assert_eq!(protos.len(), 1);
        assert_eq!(protos[0].severity, SEV_INFO);

        let plain = analyze_js(
            "https://example.com/app.js",
            "node.innerHTML = data; mergeDeep(target, __proto__)",
        );
        for finding in &plain {
            match finding.kind.as_str() {
                KIND_DOM_SINK | KIND_PROTO => assert_eq!(finding.severity, SEV_LOW),
                _ => {}
            }
        }
    }

    #[test]
    fn openapi_paths_become_one_finding_per_parameter() {
        let doc = br#"{
          "openapi": "3.0.0",
          "paths": {
            "/users/{id}": {
              "get": {"parameters": [{"name": "id", "in": "path"}, {"name": "expand", "in": "query"}]}
            }
          }
        }"#;
        let found = parse_openapi("https://a.example/openapi.json", doc);
        assert_eq!(found.len(), 2, "one per parameter");
        assert!(found.iter().all(|f| f.kind == KIND_OPENAPI));
        let mut names: Vec<&str> = found.iter().map(|f| f.param.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["expand", "id"]);

        assert!(parse_openapi("https://a.example/config.json", br#"{"hello":"world"}"#).is_empty());
    }

    #[test]
    fn blast_radius_names_the_provider_and_ignores_unknown_classes() {
        let found = blast_radius("github_token", "ghp_example", "https://a.example/app.js");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, KIND_BLAST);
        assert!(found[0].detail.contains("GitHub"));
        assert_eq!(found[0].evidence, "ghp_example");
        assert!(blast_radius("unknown_thing", "x", "https://a.example/").is_empty());
    }

    #[test]
    fn scoring_orders_high_before_info_and_caps_at_a_hundred() {
        let mut found = vec![
            Finding::new(KIND_HEADER, SEV_INFO, "", "", String::new(), ""),
            Finding::new(KIND_HEADER, SEV_HIGH, "", "", String::new(), ""),
            Finding::new(KIND_LEAK, SEV_HIGH, "", "", String::new(), ""),
            Finding::new(KIND_REDIRECT, SEV_HIGH, "", "", String::new(), ""),
        ];
        score(&mut found);
        sort_findings(&mut found);
        assert_eq!(
            found[0].score, 95,
            "leak/redirect get the exploitable bonus"
        );
        assert_eq!(found[found.len() - 1].severity, SEV_INFO);
        assert!(found.iter().all(|finding| finding.score <= 100));

        let mut low = vec![Finding::new(
            KIND_REFLECT,
            SEV_LOW,
            "",
            "",
            String::new(),
            "",
        )];
        score(&mut low);
        assert_eq!(low[0].score, 20, "a text-context reflect gets no bonus");
    }

    #[test]
    fn the_user_agent_is_stable_per_host_and_varies_across_hosts() {
        let first = user_agent_for_host("a.example");
        assert_eq!(first, user_agent_for_host("a.example"));
        assert!(first.contains("Mozilla/5.0"));
        let distinct: std::collections::HashSet<&str> = [
            "a.example",
            "b.example",
            "c.example",
            "d.example",
            "e.example",
            "f.example",
        ]
        .iter()
        .map(|host| user_agent_for_host(host))
        .collect();
        assert!(distinct.len() >= 2);
    }

    #[test]
    fn a_canary_is_the_marker_plus_eight_hex_characters() {
        let canary = new_canary();
        assert_eq!(canary.len(), 14);
        assert!(canary.starts_with("jsscan"));
        assert!(canary[6..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn host_level_dedupe_keeps_the_first_occurrence() {
        let mut seen = HashMap::new();
        let rows = vec![
            Finding::new(
                KIND_HEADER,
                SEV_LOW,
                "A.example",
                "https://a/1",
                "csp".into(),
                "",
            ),
            Finding::new(
                KIND_HEADER,
                SEV_LOW,
                "a.example",
                "https://a/2",
                "csp".into(),
                "",
            ),
            Finding::new(
                KIND_DOM_SINK,
                SEV_LOW,
                "a.example",
                "https://a/3",
                "sink".into(),
                "",
            ),
        ];
        let kept = dedupe_host_findings(rows, &mut seen);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].url, "https://a/1");
        assert_eq!(kept[1].kind, KIND_DOM_SINK);
    }

    #[test]
    fn rfc3339_matches_go_for_a_known_epoch() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn leak_paths_and_source_maps_are_classified() {
        let leaked = classify_leak("https://a.example/.env", "SECRET=1\n");
        assert_eq!(leaked.len(), 1);
        assert_eq!(leaked[0].kind, KIND_LEAK);
        assert_eq!(leaked[0].evidence, "SECRET=1");

        let map = classify_leak(
            "https://a.example/app.js.map",
            r#"{"sourcesContent":["x"]}"#,
        );
        assert_eq!(map.len(), 1);
        assert!(classify_leak("https://a.example/app.js", "const x=1").is_empty());
    }
}
