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

/// Types the engine produces by upgrading an already-detected value rather than by a
/// pattern row of their own. Kept here, next to the code that does the upgrade, so the
/// verifier-discipline test can tell "no producer" from "produced after detection".
pub const RETAGGED_TYPES: [&str; 1] = ["supabase_service_role_jwt"];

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

            self.hits.push(Hit {
                type_name: pattern.type_name,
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
        for hit in &mut self.hits {
            classify_credential_in_url(hit);
            crate::note::classify_jwt(hit);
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
fn chunks(line: &str) -> Vec<&str> {
    if line.len() <= MAX_CHUNK {
        return vec![line];
    }
    line.as_bytes()
        .chunks(MAX_CHUNK)
        .map(|piece| std::str::from_utf8(piece).unwrap_or(""))
        .collect()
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
            // One level only — a blob inside a blob stays out.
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
}
