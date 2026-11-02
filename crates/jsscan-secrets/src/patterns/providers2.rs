//! The provider batch, second half.
//!
//! Ported from `internal/secrets/patterns_providers.go`. Three of these carry a
//! real credential whose shape identifies the provider without a keyword:
//! Supabase's project key (`sbp_`) is the management-API token, a different
//! credential from the service-role JWT; Notion's integration secret
//! (`secret_`) is not the `ntn_` token; and Zapier's catch-hook URL *is* the
//! credential, so the finding is the URL.
//!
//! Monday's token is a JWT, whose shape says nothing on its own — so it lives in
//! `monday_patterns` and needs the keyword to be claimed.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::{is_alphanumeric, is_lower_hex};

static PROVIDERS2: OnceLock<Vec<Pattern>> = OnceLock::new();
static MONDAY: OnceLock<Vec<Pattern>> = OnceLock::new();

pub fn provider_patterns2() -> &'static [Pattern] {
    PROVIDERS2.get_or_init(|| {
        vec![
            built(
                r"\bsbp_[a-z0-9]{40}\b",
                "supabase_project_key",
                "critical",
                "Supabase project API key (management token)",
                valid_supabase_project_key,
            ),
            built(
                r"\bsecret_[A-Za-z0-9]{43}\b",
                "notion_integration_secret",
                "critical",
                "Notion integration secret",
                valid_notion_integration_secret,
            ),
            built(
                r"https://hooks\.zapier\.com/hooks/catch/[A-Za-z0-9]{10,}/[A-Za-z0-9]{10,}",
                "zapier_catch_hook",
                "high",
                "Zapier catch-hook URL (the URL is the credential)",
                valid_zapier_catch_hook,
            ),
            built(
                r"\bfigd_[A-Za-z0-9_\-]{40}\b",
                "figma_personal_access_token",
                "high",
                "Figma personal access token",
                valid_figma_pat,
            ),
            built(
                r"\bsk_(?:live|test)_[A-Za-z0-9_\-]{20,}\b",
                "clerk_secret_key",
                "critical",
                "Clerk secret key",
                valid_clerk_secret_key,
            ),
            built(
                r"\bphx_[A-Za-z0-9]{20,64}\b",
                "posthog_api_key",
                "high",
                "PostHog personal API key",
                valid_posthog_key,
            ),
            built(
                r"\bglsa_[A-Za-z0-9_\-]{16,80}\b",
                "grafana_service_account_token",
                "high",
                "Grafana service-account token",
                valid_grafana_token,
            ),
        ]
    })
}

#[allow(clippy::expect_used)]
pub fn monday_patterns() -> &'static [Pattern] {
    MONDAY.get_or_init(|| {
        vec![Pattern {
            // Keyword-anchored: the value is capture group 1, not the whole
            // match — the extraction engine is responsible for that distinction.
            regex: Regex::new(
                r#"(?i)monday[_-]?(?:api[_-]?)?(?:token|pat|key)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-\.=]{40,})["']?"#,
            )
            .expect("detector regex"),
            type_name: "monday_api_token",
            severity: "critical",
            description: "Monday.com API token",
            validate: Some(valid_monday_token),
            exclude_context: None,
            body_check: None,
            generic: false,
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

fn valid_supabase_project_key(value: &str) -> bool {
    value.len() == 44 && value.starts_with("sbp_") && is_lower_hex(&value[4..])
}

fn valid_notion_integration_secret(value: &str) -> bool {
    const PREFIX: &str = "secret_";
    value.len() == PREFIX.len() + 43
        && value.starts_with(PREFIX)
        && value[PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric())
}

fn valid_figma_pat(value: &str) -> bool {
    const PREFIX: &str = "figd_";
    value.len() == PREFIX.len() + 40
        && value.starts_with(PREFIX)
        && value[PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn valid_posthog_key(value: &str) -> bool {
    const PREFIX: &str = "phx_";
    let Some(rest) = value.strip_prefix(PREFIX) else {
        return false;
    };
    (20..=64).contains(&rest.len()) && is_alphanumeric(rest)
}

fn valid_grafana_token(value: &str) -> bool {
    const PREFIX: &str = "glsa_";
    let Some(rest) = value.strip_prefix(PREFIX) else {
        return false;
    };
    (16..=80).contains(&rest.len())
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Clerk's secret key and Stripe's share the `sk_live_`/`sk_test_` prefix, so
/// the shape has to tell them apart: Stripe issues 24 or more alphanumerics with
/// no dash or underscore, while Clerk's body is 20 characters or more and may
/// carry either. A value Stripe would have issued is not claimed here, so it
/// still reaches Stripe's own rule.
fn valid_clerk_secret_key(value: &str) -> bool {
    let body = if let Some(rest) = value.strip_prefix("sk_live_") {
        rest
    } else if let Some(rest) = value.strip_prefix("sk_test_") {
        rest
    } else {
        return false;
    };
    if body.len() < 20 {
        return false;
    }
    if !body
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return false;
    }
    !(body.len() >= 24 && is_alphanumeric(body))
}

/// The host is fixed: a crafted value must not be able to aim the finding at
/// another address.
fn valid_zapier_catch_hook(value: &str) -> bool {
    const PREFIX: &str = "https://hooks.zapier.com/hooks/catch/";
    let Some(rest) = value.strip_prefix(PREFIX) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 2 {
        return false;
    }
    parts
        .iter()
        .all(|part| part.len() >= 10 && part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

/// A Monday token is a JWT: three dot-separated segments, the first two headers.
fn valid_monday_token(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts[..2].iter().all(|part| part.len() >= 10) && parts[2].len() >= 20
}
