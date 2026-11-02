//! Credentials whose shape identifies the provider without a keyword.
//!
//! Ported from `internal/secrets/patterns_families.go`. A family earns a place
//! here only when the value is distinctive on its own: a keyword plus "any 32
//! characters" cannot tell a credential from a hash, and those live in the
//! keyword slice instead.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::{has_mixed_character_classes, is_lower_hex};

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();

pub fn provider_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            built(
                r"\bCFPAT-[A-Za-z0-9_\-]{43}\b",
                "contentful_personal_access_token",
                "critical",
                "Contentful personal access token",
                valid_contentful_pat,
            ),
            built(
                r"\bdp\.(?:ct|pt|sa|scim|audit)\.[A-Za-z0-9]{40,44}\b",
                "doppler_token",
                "critical",
                "Doppler token",
                valid_doppler_token,
            ),
            built(
                r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b",
                "airtable_personal_access_token",
                "critical",
                "Airtable personal access token",
                valid_airtable_pat,
            ),
            built(
                r"\bkey-[a-f0-9]{32}\b",
                "mailgun_private_key",
                "critical",
                "Mailgun private API key",
                valid_mailgun_private_key,
            ),
            built(
                r"\b(?:master-|account-)[0-9A-Za-z]{20}\b",
                "gemini_api_key",
                "critical",
                "Google Gemini API key (master or account key)",
                valid_gemini_key,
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

/// The prefix and the length the provider issues.
fn valid_contentful_pat(value: &str) -> bool {
    value.len() == 49 && value.starts_with("CFPAT-")
}

/// The kind segment and the 40-to-44 character body.
fn valid_doppler_token(value: &str) -> bool {
    let Some(body) = value.strip_prefix("dp.") else {
        return false;
    };
    let Some((kind, secret)) = body.split_once('.') else {
        return false;
    };
    if !matches!(kind, "ct" | "pt" | "sa" | "scim" | "audit") {
        return false;
    }
    (40..=44).contains(&secret.len())
}

/// `pat`, fourteen characters, a dot at index 17, then 64 hex.
fn valid_airtable_pat(value: &str) -> bool {
    if !value.starts_with("pat") {
        return false;
    }
    let Some(dot) = value.find('.') else {
        return false;
    };
    if dot != 17 {
        return false;
    }
    is_lower_hex(&value[18..])
}

/// The prefix and the thirty-two hex.
fn valid_mailgun_private_key(value: &str) -> bool {
    value.len() == 36 && value.starts_with("key-") && is_lower_hex(&value[4..])
}

/// The prefix and a body that mixes its character classes: an account id in the
/// source is not a key.
fn valid_gemini_key(value: &str) -> bool {
    let body = if let Some(rest) = value.strip_prefix("master-") {
        rest
    } else if let Some(rest) = value.strip_prefix("account-") {
        rest
    } else {
        return false;
    };
    body.len() == 20 && has_mixed_character_classes(body)
}
