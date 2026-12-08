//! The extraction loop and its merge.
//!
//! Ported from `extractSecrets` in `internal/secrets/secrets.go`. The registry is
//! swept **in order** and every acceptance rule is applied per match, because each
//! one exists for a measured false positive:
//!
//! - **Group 1 wins when present.** Keyword-anchored patterns capture the value and
//!   also match their own label; taking the whole match would report
//!   `apolloKey: "…"` as the secret.
//! - **`exclude_context` looks 80 bytes back.** An access key id inside an AWS
//!   presigned URL is public by design.
//! - **`body_check` sees the rest of the chunk plus the next line.** A PEM header is
//!   one line and its body is the next.
//! - **False positives are matched against the value only.** A UUID is kept when the
//!   pattern is specific (`!generic`), because Segment/PostHog/Algolia keys are
//!   UUID-shaped; bare, it is a correlation id.
//! - **Claimless arbitration.** A claimless detector may only claim a value no
//!   specific detector named.
//! - **The config-like retry.** A `.env` / `config.json` source is re-tested at
//!   `cfgEntropyFloor` before the generic hit is dropped.
//!
//! The merge then applies the presentation rules and collapses cross-type
//! duplicates: the bare `api_key` keyword claims anything labelled `apiKey` even
//! when a provider pattern claims the same value, and keeping both stored one key
//! twice under two types. The specific type wins, because once it is known the
//! generic label adds nothing to triage.
//!
//! **Still missing, and recorded as debt:** `determineConfidence` (the port leaves
//! `confidence` empty rather than inventing a scale) and the decoded tier from
//! `decode.go` — base64 blobs, `String.fromCharCode`, escapes and fold chains. A
//! body that ships its config as a base64 blob therefore yields nothing yet.

use std::sync::OnceLock;

use regex::Regex;

use crate::b64::{base64_blob_pattern, decode_base64_text};
use crate::decode::decode_chunk;
use crate::entropy::{calculate_entropy, entropy_ok, CFG_ENTROPY_FLOOR, ENTROPY_THRESHOLD};
use crate::filters::{config_like_url, is_false_positive, public_by_design_type};
use crate::pattern::Pattern;
use crate::registry;

/// The longest piece of a line the engine scans in one pass.
const MAX_CHUNK: usize = 4096;
/// How far back `exclude_context` looks from a match.
const EXCLUDE_LOOKBEHIND: usize = 80;
/// How much of the line is kept as evidence.
const CONTEXT_LIMIT: usize = 200;
/// Recovered strings allowed per body.
const MAX_DECODED_BLOBS_PER_BODY: usize = 50;

/// One finding, ready to store.
#[derive(Debug, Clone)]
pub struct Hit {
    pub type_name: &'static str,
    pub value: String,
    pub context: String,
    pub line_number: usize,
    pub severity: String,
    pub description: String,
    pub entropy: f64,
    /// Empty until `determineConfidence` is ported.
    pub confidence: String,
    pub generic: bool,
    pub claimless: bool,
    /// The source's binding name, when the label detector supplied one.
    pub label: String,
}

/// The generic labels a specific detector should displace.
fn is_fallback_type(type_name: &str) -> bool {
    matches!(type_name, "api_key" | "secret_key")
}

/// Types the engine produces without a pattern row of their own: post-detection
/// upgrades (supabase_service_role_jwt, jwt_signing_secret) and the multi-field
/// chunk detector (firebase_service_account). Kept here so the
/// verifier-discipline test can tell "no producer" from "produced another way".
pub const RETAGGED_TYPES: [&str; 13] = [
    "supabase_service_role_jwt",
    "jwt_signing_secret",
    "firebase_service_account",
    "stripe_bearer_token",
    "github_bearer_token",
    "shopify_bearer_token",
    "twilio_bearer_token",
    "sendgrid_bearer_token",
    "mailchimp_bearer_token",
    "hubspot_bearer_token",
    "intercom_bearer_token",
    "zendesk_bearer_token",
    "salesforce_bearer_token",
];

/// A decoded value never ranks above medium: it was recovered, not read.
fn cap_decoded_severity(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "medium",
        "medium" => "medium",
        _ => "low",
    }
}

static CLIENT_BUILD_PREFIX: OnceLock<Regex> = OnceLock::new();

/// The build-time env prefixes that inline a value into every visitor's
/// bundle: Vite's `VITE_*`, Next.js's `NEXT_PUBLIC_*`, CRA's `REACT_APP_*`
/// and Expo's `EXPO_PUBLIC_*`.
/// Firebase service-account markers. A service-account JSON carries all four
/// fields; none of them alone is a credential, so detection is a multi-field
/// window check, not a regex on a single value.
const FIREBASE_WINDOW_CHARS: usize = 2048;

static FIREBASE_TYPE_RE: OnceLock<Regex> = OnceLock::new();
static FIREBASE_KEY_ID_RE: OnceLock<Regex> = OnceLock::new();
static FIREBASE_EMAIL_RE: OnceLock<Regex> = OnceLock::new();
static FIREBASE_KEY_RE: OnceLock<Regex> = OnceLock::new();
static FIREBASE_PROJECT_RE: OnceLock<Regex> = OnceLock::new();

#[allow(clippy::expect_used)]
fn firebase_type_re() -> &'static Regex {
    FIREBASE_TYPE_RE
        .get_or_init(|| Regex::new(r#""type"\s*:\s*"service_account""#).expect("firebase type re"))
}
#[allow(clippy::expect_used)]
fn firebase_key_id_re() -> &'static Regex {
    FIREBASE_KEY_ID_RE.get_or_init(|| {
        Regex::new(r#""private_key_id"\s*:\s*"[a-f0-9]{40}""#).expect("firebase key id re")
    })
}
#[allow(clippy::expect_used)]
fn firebase_email_re() -> &'static Regex {
    FIREBASE_EMAIL_RE.get_or_init(|| {
        Regex::new(r#""client_email"\s*:\s*"([a-z0-9._-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com)""#)
            .expect("firebase email re")
    })
}
#[allow(clippy::expect_used)]
fn firebase_key_re() -> &'static Regex {
    FIREBASE_KEY_RE.get_or_init(|| {
        Regex::new(r#""private_key"\s*:\s*"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"#)
            .expect("firebase key re")
    })
}
#[allow(clippy::expect_used)]
fn firebase_project_re() -> &'static Regex {
    FIREBASE_PROJECT_RE
        .get_or_init(|| Regex::new(r#""project_id"\s*:\s*"([^"]+)""#).expect("firebase project re"))
}

/// jwtSigningContextRe marks the surrounding text that turns an unnamed
/// high-entropy value into a JWT/HMAC signing key.
static JWT_SIGNING_CONTEXT_RE: OnceLock<Regex> = OnceLock::new();

#[allow(clippy::expect_used)]
fn jwt_signing_context_re() -> &'static Regex {
    JWT_SIGNING_CONTEXT_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)jwt[_-]?secret|signing[_-]?key|\b(?:HS|RS)(?:256|384|512)\b|jose\.sign|jwt\.sign\s*\(|createhmac\s*\(|crypto\.createhmac|\bsecret["'`]?\s*[:=]"#,
        )
        .expect("jwt signing context re")
    })
}

/// The unnamed-credential types eligible for the signing-key upgrade. Named
/// token types and URLs are excluded — a token is not key material.
fn jwt_signing_retypeable(type_name: &str) -> bool {
    matches!(
        type_name,
        "high_entropy_string"
            | "credential_context_string"
            | "sensitive_call_arg"
            | "secret_key"
            | "api_key"
            | "labelled_credential"
            | "env_fallback_secret"
    )
}

static DANGEROUSLY_ALLOW_BROWSER_RE: OnceLock<Regex> = OnceLock::new();

/// The OpenAI SDK's browser escape hatch: with it set, the key executes in
/// every visitor's browser at runtime.
#[allow(clippy::expect_used)]
fn dangerously_allow_browser_re() -> &'static Regex {
    DANGEROUSLY_ALLOW_BROWSER_RE
        .get_or_init(|| Regex::new(r"dangerouslyAllowBrowser\s*:\s*true").expect("dab re"))
}

static CREDENTIAL_PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();
static CREDENTIAL_REPEATED_CHAR_RE: OnceLock<Regex> = OnceLock::new();
static CREDENTIAL_WEBPACK_CONTEXT_RE: OnceLock<Regex> = OnceLock::new();
static CREDENTIAL_SEMVER_RE: OnceLock<Regex> = OnceLock::new();
static CREDENTIAL_INTEGER_RE: OnceLock<Regex> = OnceLock::new();

#[allow(clippy::expect_used)]
fn credential_placeholder_re() -> &'static Regex {
    CREDENTIAL_PLACEHOLDER_RE.get_or_init(|| {
        Regex::new(
            r"(?i)your[-_ ]?secret|change[-_ ]?me|replace[-_ ]?with|placeholder|example|dummy|fake|test[-_ ]?secret|secret123|password123|abc123|xxxxx|00000|11111|aaaaa",
        )
        .expect("credential placeholder re")
    })
}

#[allow(clippy::expect_used)]
fn credential_repeated_char_re() -> &'static Regex {
    CREDENTIAL_REPEATED_CHAR_RE.get_or_init(|| Regex::new(r"(.){7,}").expect("repeated char re"))
}

/// Whether the context around a hit marks it as webpack/build-tool internals.
pub fn is_webpack_context(ctx: &str) -> bool {
    credential_webpack_context_re().is_match(ctx)
}

#[cfg(test)]
mod phase1_tests {
    use super::*;

    #[test]
    fn session_context_entropy_is_demoted_to_info() {
        let body = b"<meta name=\"discourse-track-view-session-id\" content=\"7InMwSbjgDrPNUYGkeINSKtWetBjssGM\">";
        let hits = extract(body, "https://community.example.com/");
        let hit = hits
            .iter()
            .find(|h| h.type_name == "high_entropy_string")
            .expect("entropy hit present");
        assert_eq!(hit.severity, "info", "session context must demote: {hit:?}");
    }

    #[test]
    fn credential_named_entropy_keeps_medium() {
        let body = b"const apiSecret = 'xK9mQ2wZ8vN3bR6tY1uJ5sD0fG7h';";
        let hits = extract(body, "https://example.com/app.js");
        let hit = hits
            .iter()
            .find(|h| h.value == "xK9mQ2wZ8vN3bR6tY1uJ5sD0fG7h")
            .expect("labelled hit present");
        assert_ne!(hit.severity, "info", "named credential must not demote: {hit:?}");
    }

    #[test]
    fn code_fragment_typed_hits_are_rejected() {
        let body = b"var x = localStorage.getItem('k'); var y = J.accessToken.indexOf(t);";
        let hits = extract(body, "https://example.com/app.js");
        for hit in &hits {
            assert!(
                !hit.value.contains("getItem") && !hit.value.contains("indexOf"),
                "code fragment leaked as a secret: {hit:?}"
            );
        }
    }

    #[test]
    fn string_array_secret_is_recovered_by_extract() {
        let body = b"var _0xa=['sk_live_','9f8a7b6c5d4e3f2a1b0c9d8e7f6']; const k=_0xa[0]+_0xa[1];";
        let hits = extract(body, "https://example.com/obf.js");
        assert!(
            hits.iter()
                .any(|h| h.value == "sk_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6"),
            "array-assembled secret not recovered: {hits:?}"
        );
    }
}

/// Whether the context names the framework session-tracking use: a
/// `discourse-track-view-session-id` meta, a script `nonce=`, or an explicit
/// session-id attribute. Measured: 471 of 477 entropy hits on upstox.com.
pub fn is_session_context(ctx: &str) -> bool {
    session_context_re().is_match(ctx)
}

#[allow(clippy::expect_used)]
fn session_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(discourse-track-view-session-id|track-view-session|name=["']nonce["']|\bnonce\s*=|session[- ]?id["']?\s*[:=])"#,
        )
        .expect("session context re")
    })
}

/// Whether a typed hit's value is a code fragment rather than a secret
/// value: dotted member access (`J.accessToken.indexOf`), a call-shaped
/// identifier (`acquireTokenByRefreshToken` alone is borderline — dotted or
/// parenthesised is decisive), or `storage.getItem`-style accessor names.
/// Real tokens never contain `.` followed by a letter-run that reads as a
/// JS identifier chain, nor parentheses.
pub fn is_code_fragment(hit: &Hit) -> bool {
    let value = hit.value.as_str();
    if hit.generic {
        return false;
    }
    // Call-shaped: an identifier immediately followed by '(' (`getItem(`,
    // `acquireToken(`). Parentheses inside a password value are data.
    if let Some(open) = value.find('(') {
        let callee = &value[..open];
        if !callee.is_empty()
            && callee
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.')
        {
            return true;
        }
    }
    let Some(dot) = value.find('.') else {
        return false;
    };
    let (head, tail) = value.split_at(dot);
    let tail = &tail[1..];
    // A dotted chain of identifier parts (`a.b.c`) with no digits-led or
    // base64-hostile characters reads as code, not as a credential value.
    let identifier_chain = !head.is_empty()
        && head.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        && !tail.is_empty()
        && tail
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.');
    if !identifier_chain {
        return false;
    }
    // JWTs and URLs contain dots but fail the identifier-chain shape (base64
    // segments start with e/y and contain '-'/'_'; URLs contain ':'). PEM
    // bodies contain newlines. What remains is `obj.prop.prop` code.
    let looks_like_code_word = |part: &str| -> bool {
        let lower = part.to_lowercase();
        lower.contains("token")
            || lower.contains("storage")
            || lower.contains("indexof")
            || lower.contains("getitem")
            || lower.contains("acquire")
            || lower.contains("refresh")
    };
    value.split('.').any(looks_like_code_word)
}

#[allow(clippy::expect_used)]
fn credential_webpack_context_re() -> &'static Regex {
    CREDENTIAL_WEBPACK_CONTEXT_RE.get_or_init(|| {
        Regex::new(r"(?i)webpack|__webpack_require__|webpackChunkName|hot\.accept|module\.hot|process\.env\.NODE_ENV|import\.meta\.hot|@vite/client|vite/client|__vite__|createHotContext|webpackJsonp|__webpack_modules__|installedChunks|webpack-dev-server")
            .expect("webpack context re")
    })
}

#[allow(clippy::expect_used)]
fn credential_semver_re() -> &'static Regex {
    CREDENTIAL_SEMVER_RE.get_or_init(|| Regex::new(r"^\d+\.\d+\.\d+$").expect("semver re"))
}

#[allow(clippy::expect_used)]
fn credential_integer_re() -> &'static Regex {
    CREDENTIAL_INTEGER_RE.get_or_init(|| Regex::new(r"^\d+$").expect("integer re"))
}

/// credential_context_string carries the scanner's least certain claims: an
/// assignment-shaped literal no typed detector owns. Three cheap
/// sub-classifiers demote the shapes that are config, not credentials. The
/// first match wins; None means the finding stands.
fn credential_context_note<'a>(value: &str, window: &str) -> Option<&'a str> {
    if credential_placeholder_re().is_match(&value.to_lowercase())
        || credential_repeated_char_re().is_match(value)
    {
        return Some("placeholder value");
    }
    if credential_webpack_context_re().is_match(window) {
        return Some("webpack/build-tool internal");
    }
    if is_structured_config_value(value) {
        return Some("structured value — not a credential shape");
    }
    None
}

/// Values that are configuration, not credentials: URLs, file paths, IPs,
/// bare integers and semver strings.
fn is_structured_config_value(value: &str) -> bool {
    if credential_semver_re().is_match(value) || credential_integer_re().is_match(value) {
        return true;
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if value.starts_with('/') || value.starts_with("./") || value.starts_with("../") {
        return true;
    }
    if let Ok(parsed) = url::Url::parse(value) {
        return !parsed.scheme().is_empty() && parsed.host_str().is_some();
    }
    false
}

static HTTPS_URL_RE: OnceLock<Regex> = OnceLock::new();
static HTTPS_HOST_RE: OnceLock<Regex> = OnceLock::new();

#[allow(clippy::expect_used)]
fn https_url_re() -> &'static Regex {
    HTTPS_URL_RE.get_or_init(|| Regex::new(r#"https?://[^\s"'<>\)\]]+"#).expect("https url re"))
}

#[allow(clippy::expect_used)]
fn https_host_re() -> &'static Regex {
    HTTPS_HOST_RE.get_or_init(|| Regex::new(r"(?i)^https?://([^/:?#]+)").expect("https host re"))
}

/// Provider domain → the bearer type its tokens retype to when a nearby
/// request names the host.
fn known_api_provider(host: &str) -> Option<&'static str> {
    const PROVIDERS: &[(&str, &str)] = &[
        ("stripe.com", "stripe_bearer_token"),
        ("github.com", "github_bearer_token"),
        ("myshopify.com", "shopify_bearer_token"),
        ("shopify.com", "shopify_bearer_token"),
        ("twilio.com", "twilio_bearer_token"),
        ("sendgrid.com", "sendgrid_bearer_token"),
        ("mailchimp.com", "mailchimp_bearer_token"),
        ("hubapi.com", "hubspot_bearer_token"),
        ("intercom.io", "intercom_bearer_token"),
        ("intercom.com", "intercom_bearer_token"),
        ("zendesk.com", "zendesk_bearer_token"),
        ("salesforce.com", "salesforce_bearer_token"),
    ];
    PROVIDERS.iter().find_map(|(domain, ty)| {
        (host == *domain || host.ends_with(&format!(".{domain}"))).then_some(*ty)
    })
}

/// Finds the HTTPS URL nearest the match inside window and reports the
/// provider retype (None when the host is unknown) plus the hostname for the
/// note. No URL nearby means no signal at all.
fn access_token_context(window: &str, center: usize) -> (Option<&'static str>, Option<String>) {
    let mut best: Option<(usize, usize)> = None;
    let mut best_dist = usize::MAX;
    for found in https_url_re().find_iter(window) {
        let dist = found.start().abs_diff(center);
        if dist < best_dist {
            best_dist = dist;
            best = Some((found.start(), found.end()));
        }
    }
    let Some((start, end)) = best else {
        return (None, None);
    };
    let raw = &window[start..end];
    let Some(caps) = https_host_re().captures(raw) else {
        return (None, None);
    };
    let host = caps[1].to_lowercase();
    (known_api_provider(&host), Some(host))
}

#[allow(clippy::expect_used)]
fn client_build_prefix_re() -> &'static Regex {
    CLIENT_BUILD_PREFIX.get_or_init(|| {
        Regex::new(r"\b(?:VITE_|NEXT_PUBLIC_|REACT_APP_|EXPO_PUBLIC_)[A-Z0-9_]+")
            .expect("client-build prefix regex")
    })
}

/// A value under a client-build env prefix is public by construction, so the
/// finding escalates one tier. Critical and unknown severities pass through.
fn bump_secret_severity(severity: &str) -> String {
    match severity {
        "info" => "low".to_string(),
        "low" => "medium".to_string(),
        "medium" => "high".to_string(),
        "high" => "critical".to_string(),
        other => other.to_string(),
    }
}

struct State<'a> {
    source_url: &'a str,
    cfg_like: bool,
    entropy_floor: f64,
    hits: Vec<Hit>,
    seen: std::collections::HashSet<String>,
    named: std::collections::HashSet<String>,
}

impl<'a> State<'a> {
    fn new(source_url: &'a str) -> Self {
        let cfg_like = config_like_url(source_url);
        let entropy_floor = if cfg_like {
            CFG_ENTROPY_FLOOR
        } else {
            ENTROPY_THRESHOLD
        };
        Self {
            source_url,
            cfg_like,
            entropy_floor,
            hits: Vec::new(),
            seen: std::collections::HashSet::new(),
            named: std::collections::HashSet::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_chunk(
        &mut self,
        chunk: &str,
        line_number: usize,
        decoded_label: &str,
        floor: f64,
        lookahead: &str,
        skip_generic: bool,
    ) {
        for pattern in registry() {
            self.scan_pattern(
                pattern,
                chunk,
                line_number,
                decoded_label,
                floor,
                lookahead,
                skip_generic,
            );
        }
        self.scan_firebase_service_account(chunk, line_number, decoded_label);
    }

    /// Multi-field Firebase service-account check over one chunk. All four
    /// markers must start inside a single 2048-char window; the reported value
    /// is the client_email, which uniquely names the account.
    fn scan_firebase_service_account(
        &mut self,
        chunk: &str,
        line_number: usize,
        decoded_label: &str,
    ) {
        let markers = [
            firebase_type_re(),
            firebase_key_id_re(),
            firebase_email_re(),
            firebase_key_re(),
        ];
        let mut starts: Vec<usize> = Vec::new();
        for re in markers {
            starts.extend(re.find_iter(chunk).map(|m| m.start()));
        }
        for start in starts {
            let end = (start + FIREBASE_WINDOW_CHARS).min(chunk.len());
            let window = &chunk[start..end];
            if !firebase_type_re().is_match(window)
                || !firebase_key_id_re().is_match(window)
                || !firebase_key_re().is_match(window)
            {
                continue;
            }
            let Some(email_match) = firebase_email_re().captures(window) else {
                continue;
            };
            let email = email_match[1].to_string();
            let mut key = format!("firebase_service_account:{email}:{}", self.source_url);
            if !decoded_label.is_empty() {
                key.push(':');
                key.push_str(decoded_label);
            }
            if self.seen.contains(&key) {
                continue;
            }
            self.seen.insert(key);
            self.named.insert(email.clone());

            let project = firebase_project_re()
                .captures(window)
                .map(|m| m[1].to_string())
                .unwrap_or_else(|| "<project-id>".to_string());
            let mut severity = "critical".to_string();
            let mut description = format!(
                "Firebase service account credential — full project admin access; revoke at console.firebase.google.com/project/{project}/settings/serviceaccounts"
            );
            if !decoded_label.is_empty() {
                severity = cap_decoded_severity(&severity).to_string();
                description.push_str(&format!(" ({decoded_label})"));
            }
            if self.cfg_like {
                description.push_str(" (from config-like file)");
            }
            let mut context = chunk.trim().to_string();
            if context.len() > CONTEXT_LIMIT {
                context.truncate(CONTEXT_LIMIT);
                context.push_str("...");
            }
            let entropy = calculate_entropy(&email);
            self.hits.push(Hit {
                type_name: "firebase_service_account",
                value: email.clone(),
                context,
                line_number,
                severity,
                description,
                entropy,
                confidence: crate::confidence::determine_confidence(
                    "firebase_service_account",
                    &email,
                    entropy,
                )
                .to_string(),
                generic: false,
                claimless: false,
                label: String::new(),
            });
            return;
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::expect_used)]
    fn scan_pattern(
        &mut self,
        pattern: &Pattern,
        chunk: &str,
        line_number: usize,
        decoded_label: &str,
        floor: f64,
        lookahead: &str,
        skip_generic: bool,
    ) {
        if pattern.generic && skip_generic {
            return;
        }

        for captures in pattern.regex.captures_iter(chunk) {
            let whole = captures.get(0).expect("group 0 always matches");
            let value = match captures.get(1) {
                Some(group) => group.as_str(),
                None => whole.as_str(),
            };
            let value = value.trim_matches(['"', '\'']);

            if let Some(exclude) = &pattern.exclude_context {
                let start = whole.start().saturating_sub(EXCLUDE_LOOKBEHIND);
                if exclude.is_match(&chunk[start..whole.start()]) {
                    continue;
                }
            }

            if let Some(body_check) = pattern.body_check {
                let mut rest = chunk[whole.end()..].to_string();
                if !lookahead.is_empty() {
                    rest.push('\n');
                    rest.push_str(lookahead);
                }
                if !body_check(&rest) {
                    continue;
                }
            }

            // A UUID next to a specific pattern is a real key shape; bare, it is noise.
            if is_false_positive(value, !pattern.generic) {
                continue;
            }

            let mut key = format!("{}:{}:{}", pattern.type_name, value, self.source_url);
            if !decoded_label.is_empty() {
                key.push(':');
                key.push_str(decoded_label);
            }
            if self.seen.contains(&key) {
                continue;
            }

            if pattern.claimless && self.named.contains(value) {
                continue;
            }

            let mut valid = pattern.validate.is_none_or(|check| check(value));
            if !valid && pattern.generic && floor < ENTROPY_THRESHOLD && entropy_ok(value, floor) {
                valid = true;
            }
            if !valid {
                continue;
            }
            if pattern.generic && self.named.contains(value) {
                continue;
            }

            self.seen.insert(key);
            if !pattern.generic {
                self.named.insert(value.to_string());
            }

            let entropy = calculate_entropy(value);
            let mut context = chunk.trim().to_string();
            if context.len() > CONTEXT_LIMIT {
                context.truncate(CONTEXT_LIMIT);
                context.push_str("...");
            }

            let mut severity = pattern.severity.to_string();
            let mut description = pattern.description.to_string();
            if !decoded_label.is_empty() {
                severity = cap_decoded_severity(&severity).to_string();
                description.push_str(&format!(" ({decoded_label})"));
            }
            if public_by_design_type(pattern.type_name) {
                severity = "low".to_string();
                description
                    .push_str(" (public-by-design: verify the provider's access restriction)");
            }
            if !pattern.generic && value_appears_in_url(chunk, value) {
                description.push_str(" (value appears in a URL)");
            }
            if self.cfg_like {
                description.push_str(" (from config-like file)");
            }
            // A value assigned under a client-build env prefix is public by
            // construction: the build ships the literal to every visitor, so
            // the finding escalates one tier and says why. The generic
            // entropy family is exempt — it already sits at low and a Vite
            // bundle is full of env names.
            if !pattern.generic && client_build_prefix_re().is_match(chunk) {
                severity = bump_secret_severity(&severity);
                description.push_str(
                    " — client-build prefix — value is public by construction (VITE_/NEXT_PUBLIC_/REACT_APP_/EXPO_PUBLIC_)",
                );
            }
            // The OpenAI SDK's browser escape hatch: dangerouslyAllowBrowser in
            // the surrounding context means the key executes in every visitor's
            // browser, whatever the build prefix says.
            if !pattern.generic {
                let lo = whole.start().saturating_sub(300);
                let hi = (whole.end() + 300).min(chunk.len());
                if dangerously_allow_browser_re().is_match(&chunk[lo..hi]) {
                    severity = bump_secret_severity(&severity);
                    description.push_str(
                        " — OpenAI SDK in browser context (dangerouslyAllowBrowser: true) — key is exposed to every visitor",
                    );
                }
            }
            if pattern.type_name == "credential_context_string" {
                let lo = whole.start().saturating_sub(200);
                let hi = (whole.end() + 200).min(chunk.len());
                if let Some(note) = credential_context_note(value, &chunk[lo..hi]) {
                    severity = "info".to_string();
                    description.push_str(" — ");
                    description.push_str(note);
                }
            }
            // An unnamed bearer with no prefix has no verifier, but the
            // request that carries it usually names its API host nearby. A
            // known provider retypes the finding; any other HTTPS URL at
            // least says where the token was sent.
            let mut type_name = pattern.type_name;
            if pattern.type_name == "access_token" || pattern.type_name == "bearer_token" {
                let lo = whole.start().saturating_sub(400);
                let hi = (whole.end() + 400).min(chunk.len());
                let (retype, host) = access_token_context(&chunk[lo..hi], whole.start() - lo);
                if let Some(host) = host {
                    let verb = match retype {
                        Some(ty) => {
                            type_name = ty;
                            "sent to"
                        }
                        None => "used with",
                    };
                    description.push_str(&format!(" — Bearer token {verb} {host}"));
                }
            }

            self.hits.push(Hit {
                type_name,
                value: value.to_string(),
                context,
                line_number,
                severity,
                description,
                entropy,
                confidence: crate::confidence::determine_confidence(
                    pattern.type_name,
                    value,
                    entropy,
                )
                .to_string(),
                generic: pattern.generic,
                claimless: pattern.claimless,
                label: String::new(),
            });
        }
    }

    /// Collapse cross-type duplicates, keeping the specific type.
    fn merge(&mut self) {
        let mut pick: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (index, hit) in self.hits.iter().enumerate() {
            match pick.get(&hit.value) {
                None => {
                    pick.insert(hit.value.clone(), index);
                }
                Some(&chosen) => {
                    if is_fallback_type(self.hits[chosen].type_name)
                        && !is_fallback_type(hit.type_name)
                    {
                        pick.insert(hit.value.clone(), index);
                    }
                }
            }
        }
        let keep: std::collections::HashSet<usize> = pick.values().copied().collect();
        let mut index = 0;
        self.hits.retain(|_| {
            let keep_this = keep.contains(&index);
            index += 1;
            keep_this
        });
    }
    /// Upgrade a Supabase `service_role` JWT after detection.
    ///
    /// Data-quality classifiers run on the merged hit set before the Supabase
    /// re-tag: a service_role JWT must still reach critical regardless of what
    /// the JWT classifier made of its claims.
    fn classify_findings(&mut self) {
        // Typed-detector precedence: a database URL whose password segment is
        // itself a typed credential (ghp_…, sk-…) belongs to that detector —
        // the specific pattern already claimed the password on the same chunk.
        self.hits.retain(|hit| {
            hit.type_name != "database_connection_string"
                || conn_string_password(&hit.value)
                    .map(|password| password.is_empty() || !matches_typed_secret_shape(&password))
                    .unwrap_or(true)
        });
        for hit in &mut self.hits {
            classify_credential_in_url(hit);
            crate::note::classify_jwt(hit);
            retag_jwt_signing_secret(hit);
            if hit.type_name == "private_key_pem" {
                let note = crate::note::note_private_key_pem(&hit.value);
                if !note.is_empty() {
                    hit.description.push_str(" — ");
                    hit.description.push_str(&note);
                }
            }
        }
    }

    /// A service_role key is an API key with row-level security switched off. It travels
    /// in the same JWT shape as every other token, so the upgrade happens on the decoded
    /// claim rather than in the pattern table. A key unwrapped from base64 stays medium:
    /// it was recovered, not read.
    fn retag_supabase_service_role(&mut self) {
        for hit in &mut self.hits {
            if hit.type_name != "jwt"
                || crate::verify::jwt_claim_string(&hit.value, "role") != "service_role"
                || !crate::verify::jwt_claim_string(&hit.value, "iss").contains("supabase")
            {
                continue;
            }
            let decoded = hit.description.contains("(base64-decoded)");
            hit.type_name = "supabase_service_role_jwt";
            hit.severity = if decoded { "medium" } else { "critical" }.to_string();
            hit.description = if decoded {
                "Supabase service_role JWT (full database access — bypasses row-level security) (base64-decoded)"
            } else {
                "Supabase service_role JWT (full database access — bypasses row-level security)"
            }
            .to_string();
            hit.confidence =
                crate::confidence::determine_confidence(hit.type_name, &hit.value, hit.entropy)
                    .to_string();
        }
    }
}

/// Does the value sit inside a URL on the same chunk?
fn value_appears_in_url(chunk: &str, value: &str) -> bool {
    if value.is_empty() || !chunk.contains("://") {
        return false;
    }
    let mut rest = chunk;
    while let Some(start) = rest.find("http") {
        let tail = &rest[start..];
        if tail.starts_with("http") {
            let end = tail
                .find([' ', '"', '\'', '`', '<', '>'])
                .unwrap_or(tail.len());
            if tail[..end].contains(value) {
                return true;
            }
            rest = &tail[end..];
        } else {
            break;
        }
    }
    false
}

/// Typed detectors only: no entropy family and no decoded tiers.
///
/// Ported from `ExtractTyped`. The caller is a surface where the generic family is noise —
/// a WebAssembly string table, or a response header block, where every session id looks
/// high-entropy — and where a real credential carries a provider prefix.
pub fn extract_typed(body: &[u8], source_url: &str) -> Vec<Hit> {
    let text = String::from_utf8_lossy(body);
    let mut state = State::new(source_url);
    for (index, line) in text.split('\n').enumerate() {
        for chunk in chunks(line) {
            // `skip_generic` is the typed-only switch; the floor is unused when it is set.
            state.scan_chunk(chunk, index + 1, "", state.entropy_floor, "", true);
        }
    }
    state.merge();
    state.classify_findings();
    state.retag_supabase_service_role();
    state.hits
}

/// Split a line into chunks the engine will scan.
///
/// The split is on character boundaries: slicing the byte string at a fixed offset
/// could land inside a multi-byte UTF-8 character, and `from_utf8` would then map
/// the whole piece to `""` — silently dropping up to 4 KiB of a line.
fn chunks(line: &str) -> Vec<&str> {
    if line.len() <= MAX_CHUNK {
        return vec![line];
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < line.len() {
        let mut end = (start + MAX_CHUNK).min(line.len());
        while end > start && !line.is_char_boundary(end) {
            end -= 1;
        }
        out.push(&line[start..end]);
        start = end;
    }
    out
}

/// Extract findings from one body.
///
/// The sweep, the decoded tier and the merge are implemented.
pub fn extract(body: &[u8], source_url: &str) -> Vec<Hit> {
    let text = String::from_utf8_lossy(body);
    let lines: Vec<&str> = text.split('\n').collect();
    let mut state = State::new(source_url);
    // One budget for the whole body, shared across every chunk: a bundle that folds
    // ten thousand literals must not turn the scan into a decoder.
    let mut decoded_budget = MAX_DECODED_BLOBS_PER_BODY;

    for (index, line) in lines.iter().enumerate() {
        // A PEM header may put a blank line before its body (PGP armor does), so
        // the body check needs a small window, not just the next line.
        let lookahead = lines[index + 1..(index + 5).min(lines.len())].join("\n");
        for chunk in chunks(line) {
            state.scan_chunk(chunk, index + 1, "", state.entropy_floor, &lookahead, false);

            if decoded_budget == 0 {
                continue;
            }
            // A blob that decodes to text is unwrapped once: config shipped as
            // base64 and unpacked with atob() is scanned as the text it really is.
            // A second level is unwrapped when the first decode is itself a
            // long base64 blob (double-encoded config): depth is capped at
            // two by construction, and every level draws on the same budget.
            for blob in base64_blob_pattern().find_iter(chunk) {
                if decoded_budget == 0 {
                    break;
                }
                if let Some(plain) = decode_base64_text(blob.as_str()) {
                    decoded_budget -= 1;
                    state.scan_chunk(
                        &plain,
                        index + 1,
                        "base64-decoded",
                        ENTROPY_THRESHOLD,
                        "",
                        true,
                    );
                    if decoded_budget > 0 {
                        if let Some(inner_blob_match) = base64_blob_pattern().find(&plain) {
                            if let Some(inner) =
                                decode_base64_text(inner_blob_match.as_str())
                            {
                                decoded_budget -= 1;
                                state.scan_chunk(
                                    &inner,
                                    index + 1,
                                    "base64-decoded-2",
                                    ENTROPY_THRESHOLD,
                                    "",
                                    true,
                                );
                            }
                        }
                    }
                }
            }
            // Recovered text is derived, never raw: typed detectors only (the
            // entropy family would add noise), and the severity is capped.
            for blob in decode_chunk(chunk, index + 1, decoded_budget) {
                if decoded_budget == 0 {
                    break;
                }
                decoded_budget -= 1;
                state.scan_chunk(
                    &blob.text,
                    blob.line,
                    blob.label,
                    ENTROPY_THRESHOLD,
                    "",
                    true,
                );
            }
        }
    }

    state.merge();
    state.classify_findings();
    state.retag_supabase_service_role();
    // Downgrade webpack-context generic hits to info severity: chunk hashes,
    // nonces and framework blobs are not credentials.
    for hit in state.hits.iter_mut() {
        if hit.type_name == "high_entropy_string" && is_webpack_context(&hit.context) {
            hit.severity = "info".to_string();
            hit.description =
                "High-entropy string in webpack/build-tool context — likely a chunk hash or nonce"
                    .to_string();
        }
    }
    // Context-join demotion (measured on upstox.com: 471 of 477 entropy hits
    // were Discourse session ids / nonces): an unnamed entropy string in a
    // session-tracking context is framework noise, not a candidate. The hit
    // is kept (values stay verbatim) but demoted below genuine candidates.
    for hit in state.hits.iter_mut() {
        if hit.type_name == "high_entropy_string" && is_session_context(&hit.context) {
            hit.severity = "info".to_string();
            hit.description =
                "High-entropy string in session-tracking context — likely a session id or nonce"
                    .to_string();
        }
    }
    // Identifier-fragment rejection: keyword detectors fire on code fragments
    // (`localStorage.getItem`, `J.accessToken.indexOf`) that name a token
    // flow but carry no token. A typed hit whose value is a dotted/call-shaped
    // code fragment is not a secret value.
    state.hits.retain(|hit| !is_code_fragment(hit));
    cap_generic_hits(state.hits)
}

/// Keep the highest-entropy generic hits, as Go does. A minified bundle yields far
/// more high-entropy strings than anyone will read; typed findings are never dropped.
fn cap_generic_hits(hits: Vec<Hit>) -> Vec<Hit> {
    let (mut generic, typed): (Vec<Hit>, Vec<Hit>) = hits.into_iter().partition(|hit| hit.generic);
    if generic.len() > crate::entropy::MAX_ENTROPY_HITS_PER_BODY {
        generic.sort_by(|left, right| {
            right
                .entropy
                .partial_cmp(&left.entropy)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        generic.truncate(crate::entropy::MAX_ENTROPY_HITS_PER_BODY);
    }
    let mut out = typed;
    out.extend(generic);
    out
}

/// Query-parameter names that are credential names in their own right. A param
/// outside this set needs a credential-grade value before the finding keeps
/// its severity.
const KNOWN_URL_CREDENTIAL_NAMES: [&str; 19] = [
    "token",
    "api_key",
    "apikey",
    "secret",
    "access_token",
    "auth",
    "password",
    "passwd",
    "key",
    "client_secret",
    "refresh_token",
    "bearer",
    "authorization",
    "x-api-key",
    "private_key",
    "session",
    "sid",
    "jwt",
    "credential",
];

/// One name=value pair from a URL's query string.
struct UrlQueryParam {
    name: String,
    value: String,
}

/// Extract the query pairs from a credential_in_url match. The stored value is
/// the URL itself; pairs split on ? and &, names lowercased.
fn url_query_params(raw: &str) -> Vec<UrlQueryParam> {
    let Some(start) = raw.find(['?', '&']) else {
        return Vec::new();
    };
    raw[start + 1..]
        .split('&')
        .filter_map(|seg| {
            let (name, value) = seg.split_once('=')?;
            Some(UrlQueryParam {
                name: name.to_lowercase(),
                value: value.to_string(),
            })
        })
        .collect()
}

/// The password segment of a database URL's userinfo, or None when the
/// authority carries no 'user:password@' shape.
fn conn_string_password(value: &str) -> Option<String> {
    let rest = match value.find("://") {
        Some(index) => &value[index + 3..],
        None => value,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let at = authority.rfind('@')?;
    let userinfo = &authority[..at];
    userinfo
        .find(':')
        .map(|colon| userinfo[colon + 1..].to_string())
}

/// Upgrade an unnamed credential to jwt_signing_secret when the surrounding
/// context names a JWT/HMAC signing role. Only the generic families are
/// eligible: a typed detector already named the value for what it is, and the
/// jwt type belongs to the Supabase pass.
fn retag_jwt_signing_secret(hit: &mut Hit) {
    if !jwt_signing_retypeable(hit.type_name) {
        return;
    }
    if hit.value.len() < 20 || hit.entropy < 3.8 {
        return;
    }
    if !jwt_signing_context_re().is_match(&hit.context)
        && !jwt_signing_context_re().is_match(&hit.label)
    {
        return;
    }
    hit.type_name = "jwt_signing_secret";
    hit.severity = "critical".to_string();
    hit.description =
        "potential JWT signing secret — allows minting arbitrary valid tokens".to_string();
    hit.confidence =
        crate::confidence::determine_confidence(hit.type_name, &hit.value, hit.entropy).to_string();
}

/// Whether a value matches any named (non-generic) detector — the
/// ghp_/sk-/xoxb-/AKIA/ya29./sk-ant- family. A value only the entropy family
/// would claim does not count: bare randomness in a URL parameter is exactly
/// the noise this gate exists for.
fn matches_typed_secret_shape(value: &str) -> bool {
    crate::registry().iter().any(|pattern| {
        if pattern.generic {
            return false;
        }
        if !pattern.regex.is_match(value) {
            return false;
        }
        pattern.validate.is_none_or(|validate| validate(value))
    })
}

/// The three-condition noise rule for one query parameter: the name is not a
/// known secret name, the value is short or low-entropy, and the value matches
/// no typed detector. All three must hold — a typed prefix or a known name
/// keeps the finding at its detector severity.
fn low_signal_url_param(name: &str, value: &str) -> bool {
    if KNOWN_URL_CREDENTIAL_NAMES.contains(&name) {
        return false;
    }
    let weak = value.len() < 16 || calculate_entropy(value) < 3.2;
    weak && !matches_typed_secret_shape(value)
}

/// Whether a query name belongs to the credential class the detector itself
/// matches (token/key/secret/password).
fn url_param_looks_credential_named(name: &str) -> bool {
    name.contains("token")
        || name.contains("key")
        || name.contains("secret")
        || name.contains("password")
}

/// Downgrade a credential_in_url finding to info when every credential-named
/// query parameter in the URL is low-signal — tracking and session params that
/// merely share the name shape. One high-signal parameter keeps the detector
/// severity. The type and stored value are untouched.
fn classify_credential_in_url(hit: &mut Hit) {
    if hit.type_name != "credential_in_url" {
        return;
    }
    let mut candidates = 0;
    for param in url_query_params(&hit.value) {
        if !url_param_looks_credential_named(&param.name) {
            continue;
        }
        candidates += 1;
        if !low_signal_url_param(&param.name, &param.value) {
            return;
        }
    }
    if candidates == 0 {
        return;
    }
    hit.severity = "info".to_string();
    hit.description
        .push_str(" — low-signal URL parameter — name or value does not meet credential shape");
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn a_firebase_database_url_is_detected_and_a_crafted_host_is_not() {
        let found = extract(
            b"const url='https://acme-default-rtdb.firebaseio.com';",
            "https://app.test/app.js",
        );
        assert!(
            found
                .iter()
                .any(|hit| hit.type_name == "firebase_database_url"),
            "{found:?}"
        );

        let crafted = extract(
            b"const url='https://acme.firebaseio.com.evil.test';",
            "https://app.test/app.js",
        );
        assert!(
            !crafted
                .iter()
                .any(|hit| hit.type_name == "firebase_database_url"),
            "the suffix must be the host's own"
        );
    }

    /// A Supabase-shaped JWT: three base64url segments, the payload carrying `role`.
    fn jwt(role: &str) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(
            r#"{{"role":"{role}","iss":"https://abcdefghij.supabase.co/auth/v1"}}"#
        ));
        format!("{header}.{payload}.sigAAAAAAAAAAAAAAA")
    }

    fn extract_one(body: &str) -> Vec<Hit> {
        extract(body.as_bytes(), "https://smoke.test/app.js")
    }

    #[test]
    fn a_service_role_jwt_is_retagged_after_detection() {
        let hits = extract_one(&format!("token: \"{}\"\n", jwt("service_role")));
        let upgraded = hits
            .iter()
            .find(|hit| hit.type_name == "supabase_service_role_jwt")
            .expect("the service_role claim upgrades the type");
        assert_eq!(upgraded.severity, "critical");
        assert_eq!(
            upgraded.description,
            "Supabase service_role JWT (full database access — bypasses row-level security)"
        );
        assert!(
            hits.iter().all(|hit| hit.type_name != "jwt"),
            "the JWT label must not survive the upgrade"
        );
    }

    #[test]
    fn an_anon_jwt_stays_a_jwt() {
        let hits = extract_one(&format!("token: \"{}\"\n", jwt("anon")));
        assert!(hits.iter().any(|hit| hit.type_name == "jwt"));
        assert!(hits
            .iter()
            .all(|hit| hit.type_name != "supabase_service_role_jwt"));
    }

    #[test]
    fn a_decoded_service_role_jwt_stays_medium() {
        let mut state = State::new("https://smoke.test/app.js");
        state.hits.push(Hit {
            type_name: "jwt",
            value: jwt("service_role"),
            context: String::new(),
            line_number: 1,
            severity: "medium".to_string(),
            description: "JSON Web Token (base64-decoded)".to_string(),
            entropy: 5.0,
            confidence: "medium".to_string(),
            generic: false,
            claimless: false,
            label: String::new(),
        });

        state.retag_supabase_service_role();

        assert_eq!(state.hits[0].type_name, "supabase_service_role_jwt");
        assert_eq!(state.hits[0].severity, "medium");
        assert!(state.hits[0].description.ends_with("(base64-decoded)"));
    }

    #[test]
    fn chunks_split_on_character_boundaries_without_losing_bytes() {
        // The multi-byte character straddles the 4096-byte boundary.
        let line = format!("{}é{}", "a".repeat(MAX_CHUNK - 1), "b".repeat(MAX_CHUNK));
        let parts = chunks(&line);
        assert_eq!(parts.concat(), line, "no byte may be dropped");
        assert!(
            parts.iter().all(|part| !part.is_empty()),
            "an empty piece is a dropped piece"
        );
        assert!(parts.iter().all(|part| part.len() <= MAX_CHUNK));
    }
}
