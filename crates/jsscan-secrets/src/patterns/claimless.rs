//! The claimless supplemental detectors: the end of `corePatterns`.
//!
//! Ported from `internal/secrets/secrets.go` lines ~666-722. `claimless` is the
//! whole point of these five: they may only claim a value **no specific detector
//! already named**. They sit last among the specific slices and before the generic
//! entropy family, so a provider key is never re-reported as "a static argument to
//! a signing call".
//!
//! One of the five is not here: `credential_context_string`. Its validator
//! (`validContextValue`) continues past the identifier checks into a long-value
//! entropy rule I have not read in full, and a context detector without that rule
//! lifts the value window to 200 characters and admits prose. It waits for the full
//! read.
//!
//! The other four, and why each exists:
//!
//! - **env_fallback_secret** — `key = process.env.API_KEY || "k_production_value"`.
//!   The literal is what actually ships, and no provider prefix names it.
//! - **sensitive_call_arg** — a static literal passed to `jwt.sign` /
//!   `createHmac` / `setPassword`. `validSigningArg` rejects the algorithm-registry
//!   vocabulary (`RSASSA-PKCS1-V1_5`) that shares the shape.
//! - **bearer_token** — `Authorization: "Bearer …"` inlined as a literal; the
//!   assignment-style detector cannot match it because of the space.
//! - **credential_in_url** — a credential-shaped value in a query string.
//!   `validURLQueryCredential` keeps editorial links out: a value must mix character
//!   classes, not read as a slug.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::{has_mixed_character_classes, validate_not_placeholder};

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();

pub fn claimless_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            claimless(
                r#"(?i)(?:process\.env|import\.meta\.env)\s*(?:\.\s*[A-Za-z_][A-Za-z0-9_]*|\[\s*["'\x60][A-Za-z0-9_]+["'\x60]\s*\])?\s*\|\|\s*["'\x60]([A-Za-z0-9_\-/+=]{12,})["'\x60]"#,
                "env_fallback_secret",
                "high",
                "Hardcoded fallback for missing environment variable",
                None,
            ),
            claimless(
                r#"(?i)(?:jwt\.sign|\.sign|createhmac|\.hmac|new\s+hmac|setsecret|setpassword|hashpassword)\s*\([^()]{0,80},\s*["'\x60]([A-Za-z0-9_\-/+=.]{8,})["'\x60]"#,
                "sensitive_call_arg",
                "high",
                "Static secret passed to a signing/credential call",
                Some(valid_signing_arg),
            ),
            claimless(
                r#"(?i)authorization["']?\s*:\s*["'\x60]Bearer\s+([A-Za-z0-9_\-.=+/]{20,})["'\x60]"#,
                "bearer_token",
                "high",
                "Bearer token (inlined literal)",
                Some(valid_inline_bearer),
            ),
            claimless(
                r"(?i)https?://\S{0,200}[?&][A-Za-z0-9_.\-]*(?:token|key|secret|password)[A-Za-z0-9_.\-]*=[A-Za-z0-9_\-./]{10,}",
                "credential_in_url",
                "medium",
                "Credential-shaped value in URL query string (unverified)",
                Some(valid_url_query_credential),
            ),
            // PassFinder-lite: a credential-use word attached to an otherwise
            // unnamed literal. The value window is 200 characters — the old 40-cap
            // hid every long credential this detector was best at, and length is a
            // scoring input in the validator rather than a wall.
            claimless(
                r#"(?i)(?:password|passwd|pwd|token|secret|credential|apikey|api[_-]?key|bearer|signin|jwt|passphrase|private[_-]?key|signing[_-]?key)["'\x60]?\s*[:=]\s*["'\x60]([A-Za-z0-9@#$%^&*_\-+=./]{10,200})["'\x60]"#,
                "credential_context_string",
                "medium",
                "Credential-named string (unverified)",
                Some(valid_credential_context_string),
            ),
        ]
    })
}

/// The context detector's gate: not a placeholder, not percent-encoded, not a
/// digit run, not an identifier — and a long value must carry a credential
/// alphabet (mixed classes and real entropy), or lifting the window to 200
/// characters would admit prose and log lines that follow a keyword.
/// The regex detector's gate: `valid_context_value` plus the guess-class
/// exclusions — a UUID or a bare hex digest bound by a credential-shaped
/// keyword that no typed detector owns is an identifier or a hash (instrument
/// keys, aria/config blobs), not a key. UUIDs under apiKey stay — Segment,
/// PostHog and Algolia issue them — because the api_key detector claims those
/// first, and `context_label` keeps the permissive gate.
pub(crate) fn valid_credential_context_string(value: &str) -> bool {
    valid_context_value(value)
        && !crate::filters::uuid_value(value)
        && !(crate::util::is_hex_only(value) && value.len() >= 32)
}

pub(crate) fn valid_context_value(value: &str) -> bool {
    use crate::entropy::{calculate_entropy, contains_common_word, ENTROPY_WORD_ESCAPE};
    use crate::filters::looks_like_identifier;
    use crate::util::{all_digits, is_identifier_shaped, validate_not_placeholder};

    if !validate_not_placeholder(value) {
        return false;
    }
    if percent_encoded(value) || all_digits(value) {
        return false;
    }
    if is_identifier_shaped(value) || looks_like_identifier(value) {
        return false;
    }
    // A printf-style placeholder ("%filtered%") is template text, not a literal.
    if percent_placeholder(value) {
        return false;
    }
    let entropy = calculate_entropy(value);
    if value.len() > 40 && (entropy < 3.5 || !has_mixed_character_classes(value)) {
        return false;
    }
    !(contains_common_word(value) && entropy < ENTROPY_WORD_ESCAPE)
}

/// Whether the value is entirely a `%name%` placeholder.
fn percent_placeholder(value: &str) -> bool {
    let inner = value
        .strip_prefix('%')
        .and_then(|rest| rest.strip_suffix('%'));
    match inner {
        Some(inner) => {
            !inner.is_empty()
                && inner.len() <= 32
                && !inner.contains('%')
                && !inner.contains(char::is_whitespace)
        }
        None => false,
    }
}

/// A single `%`-escaped octet. Credential literals are never percent-encoded;
/// chart labels and asset names are.
fn percent_encoded(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.windows(3).any(|window| {
        window[0] == b'%' && window[1].is_ascii_hexdigit() && window[2].is_ascii_hexdigit()
    })
}

#[allow(clippy::expect_used)]
fn claimless(
    regex: &str,
    type_name: &'static str,
    severity: &'static str,
    description: &'static str,
    validate: Option<fn(&str) -> bool>,
) -> Pattern {
    Pattern {
        regex: Regex::new(regex).expect("detector regex"),
        type_name,
        severity,
        description,
        validate,
        exclude_context: None,
        body_check: None,
        generic: false,
        claimless: true,
    }
}

/// Rejects the algorithm-registry vocabulary that shares the signing-call shape:
/// `RSASSA-PKCS1-V1_5` and friends name an algorithm, not a key.
fn valid_signing_arg(value: &str) -> bool {
    if value == value.to_uppercase() && value.contains('-') {
        return false;
    }
    validate_not_placeholder(value)
}

/// A real token mixes character classes; an all-letters identifier does not.
fn valid_inline_bearer(value: &str) -> bool {
    has_mixed_character_classes(value) && validate_not_placeholder(value)
}

/// At least one query value must carry credential material rather than read as a
/// slug — "…/post?token=how-to-deploy" is not a leak.
fn valid_url_query_credential(raw_url: &str) -> bool {
    for segment in raw_url.split('&') {
        let Some(eq) = segment.find('=') else {
            continue;
        };
        let value = &segment[eq + 1..];
        if value.len() >= 10 && has_mixed_character_classes(value) {
            return true;
        }
    }
    false
}
