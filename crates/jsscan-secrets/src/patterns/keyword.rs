//! The keyword-anchored batch.
//!
//! Ported from `internal/secrets/patterns_keyword.go`. These families have no
//! shape of their own: a bare 32-character string is a hash as often as it is a
//! key. The provider's name next to the value is the discriminator, and the
//! validator's length rule does the rest.
//!
//! **The value is capture group 1, not the whole match.** Every regex here also
//! matches the keyword and the separator; the extraction engine takes group 1.
//! A reader that took the whole match would report `apolloKey: "…"` as the
//! secret.
//!
//! Each rule captures the provider's whole alphabet rather than a fixed number
//! of characters, and the length rule lives in the validator. RE2 has no
//! negative lookahead, so a fixed count would report the first N characters of a
//! longer value — a credential that is not the credential, and the value is the
//! thing a reader copies out.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::{is_alphanumeric, is_hex_only, is_lower_alphanumeric, is_lower_hex};

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();

pub fn keyword_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            built(
                r#"(?i)apollo(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-zA-Z0-9]{20,40})["']?"#,
                "apollo_api_key",
                "high",
                "Apollo.io API key",
                valid_apollo_key,
            ),
            built(
                r#"(?i)autodesk(?:[_-]?client)?(?:[_-]?id)?["']?\s*[:=]\s*["']?([0-9A-Za-z]{28,40})["']?"#,
                "autodesk_client_id",
                "low",
                "Autodesk Forge client id (public identifier)",
                valid_autodesk_client_id,
            ),
            built(
                r#"(?i)autodesk(?:[_-]?client)?(?:[_-]?secret)?["']?\s*[:=]\s*["']?([0-9A-Za-z]{14,24})["']?"#,
                "autodesk_client_secret",
                "critical",
                "Autodesk Forge client secret",
                valid_autodesk_client_secret,
            ),
            built(
                r#"(?i)bitly(?:[_-]?api)?(?:[_-]?token)?["']?\s*[:=]\s*["']?([a-zA-Z0-9\-]{36,48})["']?"#,
                "bitly_access_token",
                "high",
                "Bitly access token",
                valid_bitly_token,
            ),
            built(
                r#"(?i)miro(?:[_-]?api)?(?:[_-]?token)?["']?\s*[:=]\s*["']?([0-9a-zA-Z]{24,34})["']?"#,
                "miro_api_token",
                "high",
                "Miro REST API token",
                valid_miro_token,
            ),
            built(
                r#"(?i)pdfshift(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([0-9a-f]{28,36})["']?"#,
                "pdfshift_api_key",
                "medium",
                "PDFShift API key",
                valid_pdfshift_key,
            ),
            built(
                r#"(?i)pdflayer(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-z0-9]{28,36})["']?"#,
                "pdflayer_api_key",
                "medium",
                "PDFLayer API key",
                valid_pdflayer_key,
            ),
            built(
                r#"(?i)html2pdf(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-zA-Z0-9]{60,72})["']?"#,
                "html2pdf_api_key",
                "medium",
                "html2pdf.app API key",
                valid_html2pdf_key,
            ),
            built(
                r#"(?i)mailerlite(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-z0-9]{28,36})["']?"#,
                "mailerlite_api_key",
                "high",
                "MailerLite API key",
                valid_mailerlite_key,
            ),
            built(
                r#"(?i)convertkit(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-z0-9A-Z_]{20,30})["']?"#,
                "convertkit_api_key",
                "high",
                "ConvertKit API key",
                valid_convertkit_key,
            ),
            // The key alone is indistinguishable from a search-only key, which
            // is public; the application id it is paired with is what tells an
            // admin key from a search key.
            built(
                r#"(?i)(?:algolia|appid)(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-zA-Z0-9]{28,36})["']?"#,
                "algolia_admin_key",
                "high",
                "Algolia admin API key (the search-only key is public by design)",
                valid_algolia_key,
            ),
            built(
                r#"(?i)pagerduty(?:[_-]?(?:rest|api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{16,64})["']?"#,
                "pagerduty_token",
                "high",
                "PagerDuty REST API token",
                valid_pagerduty_token,
            ),
            built(
                r#"(?i)circleci(?:[_-]?(?:api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?([0-9a-fA-F]{40,64})["']?"#,
                "circleci_token",
                "high",
                "CircleCI personal API token",
                valid_circleci_token,
            ),
            built(
                r#"(?i)deepseek(?:[_-]?(?:api))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{30,64})["']?"#,
                "deepseek_api_key",
                "high",
                "DeepSeek API key",
                valid_deepseek_key,
            ),
            built(
                r#"(?i)cohere(?:[_-]?(?:api))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9]{40,64})["']?"#,
                "cohere_api_key",
                "high",
                "Cohere API key",
                valid_cohere_key,
            ),
            built(
                r#"(?i)vercel(?:[_-]?(?:api|access))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9]{20,64})["']?"#,
                "vercel_api_token",
                "high",
                "Vercel access token",
                valid_vercel_token,
            ),
            built(
                r#"(?i)mistral(?:[_-]?(?:api))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9]{32,64})["']?"#,
                "mistral_api_key",
                "high",
                "Mistral API key",
                valid_mistral_key,
            ),
            built(
                r#"(?i)okta(?:[_-]?(?:api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?(00[A-Za-z0-9_=\-]{40})["']?"#,
                "okta_api_token",
                "high",
                "Okta API token (SSWS)",
                valid_okta_token,
            ),
            built(
                r#"(?i)netlify(?:[_-]?(?:api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?([a-z0-9=_\-]{40,46})["']?"#,
                "netlify_access_token",
                "high",
                "Netlify access token",
                valid_netlify_token,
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

/// Twenty characters, alphanumerics plus the two separators its keys use.
fn valid_pagerduty_token(value: &str) -> bool {
    value.len() == 20
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn valid_circleci_token(value: &str) -> bool {
    value.len() == 40 && is_hex_only(value)
}

fn valid_deepseek_key(value: &str) -> bool {
    (30..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn valid_cohere_key(value: &str) -> bool {
    value.len() == 40 && is_alphanumeric(value)
}

/// Rejects a Vercel project id (`prj_…`), which is not a secret.
fn valid_vercel_token(value: &str) -> bool {
    (20..=64).contains(&value.len()) && !value.starts_with("prj_") && is_alphanumeric(value)
}

fn valid_mistral_key(value: &str) -> bool {
    value.len() == 32 && is_alphanumeric(value)
}

/// The 40–46 lowercase alphabet from the gitleaks shape.
fn valid_netlify_token(value: &str) -> bool {
    (40..=46).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_digit()
                || byte.is_ascii_lowercase()
                || byte == b'='
                || byte == b'_'
                || byte == b'-'
        })
}

/// The `00` prefix and forty base64url-safe characters.
fn valid_okta_token(value: &str) -> bool {
    value.len() == 42
        && value.starts_with("00")
        && value[2..].bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'=' || byte == b'-'
        })
}

fn valid_apollo_key(value: &str) -> bool {
    value.len() == 22 && is_alphanumeric(value)
}

fn valid_autodesk_client_id(value: &str) -> bool {
    value.len() == 32 && is_alphanumeric(value)
}

fn valid_autodesk_client_secret(value: &str) -> bool {
    value.len() == 16 && is_alphanumeric(value)
}

fn valid_bitly_token(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_miro_token(value: &str) -> bool {
    value.len() == 27 && is_alphanumeric(value)
}

fn valid_pdfshift_key(value: &str) -> bool {
    value.len() == 32 && is_lower_hex(value)
}

fn valid_pdflayer_key(value: &str) -> bool {
    value.len() == 32 && is_lower_alphanumeric(value)
}

fn valid_html2pdf_key(value: &str) -> bool {
    value.len() == 64 && is_alphanumeric(value)
}

fn valid_mailerlite_key(value: &str) -> bool {
    value.len() == 32 && is_lower_alphanumeric(value)
}

fn valid_convertkit_key(value: &str) -> bool {
    value.len() == 22
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_algolia_key(value: &str) -> bool {
    value.len() == 32 && is_alphanumeric(value)
}
