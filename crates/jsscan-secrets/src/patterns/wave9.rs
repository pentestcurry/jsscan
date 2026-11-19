//! The wave-9 detectors: five provider credentials added with read-only
//! verifiers.
//!
//! Ported from `internal/secrets/patterns_wave9.go`. Two carry a
//! self-describing token prefix (Docker Hub PAT, Buildkite user token); the
//! other three are keyword-bound or context-bound because the provider
//! publishes no stable token shape.
//!
//! The bounded quantifiers (`{32,128}`, `{35}`) are followed by an explicit
//! delimiter class: RE2 has no lookahead, so without it a longer run of token
//! characters would be silently truncated into a valid-looking capture.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;

static WAVE9: OnceLock<Vec<Pattern>> = OnceLock::new();

#[allow(clippy::expect_used)]
pub fn wave9_patterns() -> &'static [Pattern] {
    WAVE9.get_or_init(|| {
        vec![
            built(
                r"\bdckr_pat_[A-Za-z0-9_\-]{27}\b",
                "dockerhub_access_token",
                "critical",
                "Docker Hub personal access token",
                valid_dockerhub_access_token,
            ),
            built(
                r"\bbkua_[A-Za-z0-9_\-]{20,80}\b",
                "buildkite_api_token",
                "high",
                "Buildkite API access token",
                valid_buildkite_api_token,
            ),
            Pattern {
                regex: Regex::new(
                    r#"(?i)bitrise(?:[_-]?(?:api|access|personal)?(?:[_-]?token)?)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{32,128})(?:["'\s;,.}\)\]]|$)"#,
                )
                .expect("detector regex"),
                type_name: "bitrise_personal_access_token",
                severity: "high",
                description: "Bitrise personal access token",
                validate: Some(valid_bitrise_token),
                exclude_context: None,
                body_check: None,
                generic: false,
                claimless: false,
            },
            // Auth0 client secrets are label-bound: the word auth0 must appear
            // on the same line as the client_secret assignment, either before
            // or after it. A bare client_secret without Auth0 context stays
            // the generic type.
            Pattern {
                regex: Regex::new(
                    r#"(?i)auth0[^\n]{0,160}client[_-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{32,128})(?:["'\s;,.}\)\]]|$)"#,
                )
                .expect("detector regex"),
                type_name: "auth0_client_secret",
                severity: "critical",
                description: "Auth0 client secret",
                validate: Some(valid_auth0_client_secret),
                exclude_context: None,
                body_check: None,
                generic: false,
                claimless: false,
            },
            Pattern {
                regex: Regex::new(
                    r#"(?i)client[_-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{32,128})(?:["'\s;,.}\)\]]|$)[^\n]{0,160}auth0"#,
                )
                .expect("detector regex"),
                type_name: "auth0_client_secret",
                severity: "critical",
                description: "Auth0 client secret",
                validate: Some(valid_auth0_client_secret),
                exclude_context: None,
                body_check: None,
                generic: false,
                claimless: false,
            },
            // Firebase web API keys are AIza-shaped Google API keys whose
            // Firebase context (the word firebase, a firebaseapp.com
            // authDomain, or a firebaseio.com databaseURL) appears on the same
            // line, either before or after the key. Without that context the
            // key stays the generic google_api_key.
            Pattern {
                regex: Regex::new(
                    r#"(?i)firebase[^\n]{0,200}(AIza[0-9A-Za-z_\-]{35})(?:[^0-9A-Za-z_\-]|$)"#,
                )
                .expect("detector regex"),
                type_name: "firebase_web_api_key",
                severity: "low",
                description: "Firebase web API key (client key — check API restrictions)",
                validate: Some(valid_firebase_web_api_key),
                exclude_context: None,
                body_check: None,
                generic: false,
                claimless: false,
            },
            Pattern {
                regex: Regex::new(
                    r#"(AIza[0-9A-Za-z_\-]{35})(?:[^0-9A-Za-z_\-]|$)[^\n]{0,200}(?:firebaseapp\.com|firebaseio\.com|firebasedatabase\.app|firebase)"#,
                )
                .expect("detector regex"),
                type_name: "firebase_web_api_key",
                severity: "low",
                description: "Firebase web API key (client key — check API restrictions)",
                validate: Some(valid_firebase_web_api_key),
                exclude_context: None,
                body_check: None,
                generic: false,
                claimless: false,
            },
            // Azure Storage account keys are 64 random bytes as 88-char
            // base64 and only appear as the AccountKey field of a connection
            // string or config blob — the label is the tell. No read-only
            // verifier: proving a storage key means touching the account.
            built(
                r#"(?i)accountkey["']?\s*[:=]\s*["']?([A-Za-z0-9+/]{86}==)"#,
                "azure_storage_account_key",
                "critical",
                "Azure Storage account key",
                valid_azure_storage_account_key,
            ),
        ]
    })
}

#[allow(clippy::expect_used)]
fn built(
    regex: &str,
    type_name: &'static str,
    severity: &'static str,
    description: &'static str,
    validate: fn(&str) -> bool,
) -> Pattern {
    Pattern {
        regex: Regex::new(regex).expect("detector regex"),
        type_name,
        severity,
        description,
        validate: Some(validate),
        exclude_context: None,
        body_check: None,
        generic: false,
        claimless: false,
    }
}

fn valid_dockerhub_access_token(value: &str) -> bool {
    value.starts_with("dckr_pat_") && value.len() == "dckr_pat_".len() + 27
}

fn valid_buildkite_api_token(value: &str) -> bool {
    value.starts_with("bkua_") && (24..=84).contains(&value.len()) && token_charset_ok(value)
}

fn valid_bitrise_token(value: &str) -> bool {
    (32..=128).contains(&value.len()) && token_charset_ok(value) && token_has_digit(value)
}

fn valid_auth0_client_secret(value: &str) -> bool {
    (32..=128).contains(&value.len()) && token_charset_ok(value) && token_has_digit(value)
}

fn valid_azure_storage_account_key(value: &str) -> bool {
    if value.len() != 88 || !value.ends_with("==") {
        return false;
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    {
        return false;
    }
    // Sixty-four random bytes base64-encode to a near-full alphabet; a run of
    // one character or a short repeated table is not a key.
    let distinct: std::collections::HashSet<u8> = value.bytes().collect();
    distinct.len() >= 16
}

fn valid_firebase_web_api_key(value: &str) -> bool {
    value.starts_with("AIza") && value.len() == 39 && token_charset_ok(value)
}

/// Whether every byte is in the token alphabet shared by these providers:
/// letters, digits, underscore and hyphen.
fn token_charset_ok(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn token_has_digit(value: &str) -> bool {
    value.bytes().any(|byte| byte.is_ascii_digit())
}
