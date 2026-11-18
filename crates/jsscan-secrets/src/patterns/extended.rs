//! The long tail of provider credentials, plus the generic entropy family.
//!
//! Ported from `internal/secrets/patterns.go`. Two shapes live here: a provider
//! whose name sits next to a value of *that provider's* length, and the generic
//! key material that has no provider at all.
//!
//! The generic rule is last in the registry on purpose: a specific detector gets
//! first claim on a value, and the entropy family only sees what nobody else
//! claimed. Its `validate` hook (`validateHighEntropy` in Go) is the entropy gate
//! and lands with the extraction engine — a bare `true` here would let the
//! generic family claim everything.
//!
//! Two shapes from the research are deliberately absent: the Zapier catch-hook
//! (ported in `providers2` with its host pinned) and Azure DevOps PATs, which
//! wait for a real sample rather than a shape-only match.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::{is_lower_alphanumeric, is_lower_hex};

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();
static ENTROPY: OnceLock<Vec<Pattern>> = OnceLock::new();

pub fn extended_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            built(
                r"\blin_api_[A-Za-z0-9]{40}\b",
                "linear_api_key",
                "critical",
                "Linear API key",
                valid_linear_api_key,
            ),
            built(
                r#"(?i)linear["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?"#,
                "linear_client_secret",
                "critical",
                "Linear client secret",
                valid_linear_client_secret,
            ),
            built(
                r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b",
                "github_fine_grained_pat",
                "critical",
                "GitHub fine-grained personal access token",
                valid_github_fine_grained_pat,
            ),
            built(
                r"\bglpat-[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b",
                "gitlab_routable_pat",
                "critical",
                "GitLab routable personal access token",
                valid_gitlab_routable_pat,
            ),
            built(
                r#"(?i)bitbucket["']?\s*[:=]\s*["']?([a-z0-9]{32})["']?"#,
                "bitbucket_client_id",
                "low",
                "Bitbucket OAuth client id (public identifier)",
                valid_bitbucket_client_id,
            ),
            built(
                r#"(?i)bitbucket["']?\s*[:=]\s*["']?([a-z0-9=_\-]{64})["']?"#,
                "bitbucket_client_secret",
                "critical",
                "Bitbucket OAuth client secret",
                valid_bitbucket_client_secret,
            ),
            built(
                r"\bATATT3[A-Za-z0-9_\-=]{150,200}\b",
                "atlassian_api_token",
                "critical",
                "Atlassian API token",
                valid_atlassian_api_token,
            ),
            built(
                r"\bntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3}\b",
                "notion_api_token",
                "critical",
                "Notion integration token",
                valid_notion_api_token,
            ),
            built(
                r#"(?i)mailchimp["']?\s*[:=]\s*["']?([a-f0-9]{32}-us\d\d)["']?"#,
                "mailchimp_api_key",
                "critical",
                "Mailchimp API key",
                valid_mailchimp_api_key,
            ),
            built(
                r#"(?i)intercom["']?\s*[:=]\s*["']?([a-z0-9=_\-]{60})["']?"#,
                "intercom_api_key",
                "critical",
                "Intercom access token",
                valid_intercom_api_key,
            ),
            built(
                r#"(?i)hubspot["']?\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']?"#,
                "hubspot_api_key",
                "critical",
                "HubSpot API key",
                valid_hubspot_api_key,
            ),
            built(
                r#"(?i)datadog["']?\s*[:=]\s*["']?([a-z0-9]{40})["']?"#,
                "datadog_access_token",
                "critical",
                "Datadog access token",
                valid_datadog_access_token,
            ),
            // The URL is the posting capability itself, like Slack's and
            // Discord's; it cannot be verified read-only, so the severity says
            // "exposed", not "verified".
            built(
                r"https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}@[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}",
                "microsoft_teams_webhook",
                "high",
                "Microsoft Teams incoming webhook (posting capability)",
                valid_microsoft_teams_webhook,
            ),
            built(
                r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b",
                "age_secret_key",
                "critical",
                "age encryption secret key",
                valid_age_secret_key,
            ),
            built(
                r#"(?i)authorization\s*:\s*["']?basic\s+([A-Za-z0-9+/]{16,}={0,2})"#,
                "http_basic_auth_header",
                "high",
                "HTTP Basic authentication header",
                valid_http_basic_auth,
            ),
            built(
                r"_authToken\s*=\s*(npm_[A-Za-z0-9]{36})\b",
                "npmrc_auth_token",
                "critical",
                "npm registry token in a .npmrc",
                valid_npmrc_auth_token,
            ),
            built(
                r"\bya29\.[A-Za-z0-9._\-]{20,200}",
                "google_oauth_token",
                "high",
                "Google OAuth2 access token",
                valid_google_oauth_token,
            ),
        ]
    })
}

/// The unnamed-credential family: a long quoted string with enough entropy to be
/// a key. Last in the registry so a specific pattern gets first claim.
#[allow(clippy::expect_used)]
pub fn entropy_pattern() -> &'static [Pattern] {
    ENTROPY.get_or_init(|| {
        vec![Pattern {
            regex: Regex::new(r#"["']([A-Za-z0-9+/_\-]{20,})["']"#).expect("detector regex"),
            type_name: "high_entropy_string",
            severity: "low",
            description: "High-entropy string (unverified)",
            // `validateHighEntropy` — the entropy/identifier/path gate.
            validate: Some(crate::entropy::validate_high_entropy),
            exclude_context: None,
            body_check: None,
            generic: true,
            claimless: false,
        }]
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

fn valid_linear_api_key(value: &str) -> bool {
    value.len() == 48 && value.starts_with("lin_api_")
}

fn valid_linear_client_secret(value: &str) -> bool {
    value.len() == 32 && is_lower_hex(value)
}

fn valid_github_fine_grained_pat(value: &str) -> bool {
    value.len() > 27 && value.len() <= 262 && value.starts_with("github_pat_")
}

fn valid_gitlab_routable_pat(value: &str) -> bool {
    if !value.starts_with("glpat-") {
        return false;
    }
    match value.find('.') {
        Some(dot) => value.len() - dot - 1 == 9,
        None => false,
    }
}

fn valid_bitbucket_client_id(value: &str) -> bool {
    value.len() == 32 && is_lower_alphanumeric(value)
}

fn valid_bitbucket_client_secret(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'='
        })
}

fn valid_atlassian_api_token(value: &str) -> bool {
    (155..=205).contains(&value.len()) && value.starts_with("ATATT3")
}

fn valid_notion_api_token(value: &str) -> bool {
    let Some(body) = value.strip_prefix("ntn_") else {
        return false;
    };
    body.len() == 46 && body[..11].bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_mailchimp_api_key(value: &str) -> bool {
    value.len() == 37 && is_lower_hex(&value[..32]) && value[32..].starts_with("-us")
}

fn valid_intercom_api_key(value: &str) -> bool {
    value.len() == 60
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'='
        })
}

fn valid_hubspot_api_key(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) || byte == b'-')
        && value.as_bytes()[8] == b'-'
        && value.as_bytes()[13] == b'-'
        && value.as_bytes()[18] == b'-'
        && value.as_bytes()[23] == b'-'
}

fn valid_datadog_access_token(value: &str) -> bool {
    value.len() == 40 && is_lower_alphanumeric(value)
}

fn valid_microsoft_teams_webhook(value: &str) -> bool {
    value.starts_with("https://")
        && value.contains(".webhook.office.com/webhookb2/")
        && value.contains("/IncomingWebhook/")
}

fn valid_age_secret_key(value: &str) -> bool {
    const PREFIX: &str = "AGE-SECRET-KEY-1";
    value.len() == 74
        && value.starts_with(PREFIX)
        && value[PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

fn valid_http_basic_auth(value: &str) -> bool {
    value.len() >= 16
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'='
        })
}

fn valid_npmrc_auth_token(value: &str) -> bool {
    value.len() == 40 && value.starts_with("npm_")
}

fn valid_google_oauth_token(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("ya29.") else {
        return false;
    };
    (20..=200).contains(&rest.len())
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}
