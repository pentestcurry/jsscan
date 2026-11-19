//! The original provider detectors.
//!
//! Ported from the `corePatterns` slice in `internal/secrets/secrets.go`, in
//! source order. Every validator here was read from the Go source; a validator
//! one condition too loose reports a credential that is not one.
//!
//! **Order inside this slice matters.** The registry puts the long tail first,
//! then these, then the generic family — so `aws_access_key_id` appears twice in
//! Go and `pagerduty_token` appears in both the keyword slice and here.
//!
//! Still to port: `razorpay_key_secret` (needs `isIdentifierShaped`), the bare
//! `AKIA` entry with its AWS presigned-URL `excludeContext`, `private_key_pem`
//! with its PEM `bodyCheck`, and the five claimless supplemental detectors
//! (`env_fallback_secret`, `sensitive_call_arg`, `bearer_token`,
//! `credential_in_url`, `credential_context_string`).

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::{all_digits, is_alnum_dash, is_ascii_alnum, is_hex_only};

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();

pub fn core_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            built(
                r"\bGOCSPX-[A-Za-z0-9_\-]{20,60}\b",
                "google_oauth_client_secret",
                "critical",
                "Google OAuth client secret",
                valid_google_oauth_client_secret,
            ),
            built(
                r"\bxapp-[0-9]-[A-Z0-9]{9,14}-[0-9]{10,16}-[a-zA-Z0-9]{32,70}\b",
                "slack_app_token",
                "critical",
                "Slack app-level token (Socket Mode)",
                valid_slack_app_token,
            ),
            built(
                r"\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b",
                "telegram_bot_token",
                "critical",
                "Telegram bot token",
                valid_telegram_bot_token,
            ),
            // The URL carries the posting capability itself.
            built(
                r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v[0-9]+)?/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,120}",
                "discord_webhook_url",
                "high",
                "Discord webhook URL (posting capability)",
                valid_discord_webhook_url,
            ),
            // The private sibling of the public `pk.` tokens that ship on purpose.
            built(
                r"\bsk\.eyJ[A-Za-z0-9_\-]{40,}\.[A-Za-z0-9_\-]{10,}\b",
                "mapbox_secret_token",
                "critical",
                "Mapbox secret token",
                valid_mapbox_secret_token,
            ),
            built(
                r"\bhf_[A-Za-z0-9]{34}\b",
                "huggingface_token",
                "high",
                "Hugging Face token",
                valid_huggingface_token,
            ),
            built(
                r"\bapi_org_[a-z]{34}\b",
                "huggingface_org_token",
                "high",
                "Hugging Face organization token",
                valid_huggingface_org_token,
            ),
            built(
                r"\bsntr(?:ys|yu)_[A-Za-z0-9_+=./\-]{40,}",
                "sentry_auth_token",
                "high",
                "Sentry auth token",
                valid_sentry_auth_token,
            ),
            built(
                r"\bx(?:keysib|smtpsib)-[0-9a-fA-F]{64}-[A-Za-z0-9]{16}\b",
                "brevo_api_key",
                "high",
                "Brevo API key",
                valid_brevo_key,
            ),
            built(
                r"\bre_[A-Za-z0-9]{24,80}\b",
                "resend_token",
                "high",
                "Resend API key",
                valid_resend_token,
            ),
            // Razorpay names its API secret `key_secret` (24-char base62, no
            // prefix). The generic secret keywords only catch the transposed
            // "secret_key" spelling, so without this the value stayed unnamed; the
            // validator keeps the length constraint and rejects identifier shapes.
            built(
                r#"(?i)\bkey[_-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9]{24})["']?"#,
                "razorpay_key_secret",
                "critical",
                "Razorpay key secret",
                valid_razorpay_key_secret,
            ),
            // --- generic keyword detectors: the keyword is the whole rule
            plain(
                r#"(?i)(?:api[_-]?key|apikey|api_key)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?"#,
                "api_key",
                "high",
                "Generic API key",
            ),
            plain(
                r#"(?i)(?:secret[_-]?key|secret_key|secret)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?"#,
                "secret_key",
                "critical",
                "Secret key / signing key",
            ),
            // (?i) applies to the whole pattern in Go, so [A-Z0-9] would accept
            // lowercase too; the validator re-checks the true shape.
            built(
                r#"(?i)aws[_-]?access[_-]?key[_-]?id["']?\s*[:=]\s*["']?([A-Z0-9]{20})["']?"#,
                "aws_access_key_id",
                "critical",
                "AWS Access Key ID",
                valid_aws_access_key_id,
            ),
            plain(
                r#"(?i)aws[_-]?secret[_-]?access[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9/+=]{40})["']?"#,
                "aws_secret_access_key",
                "critical",
                "AWS Secret Access Key",
            ),
            built(
                r"(?i)eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}",
                "jwt",
                "high",
                "JSON Web Token",
                valid_jwt,
            ),
            plain(
                r#"(?i)(?:authorization|auth[_-]?token|bearer[_-]?token)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.=]{20,})["']?"#,
                "auth_token",
                "high",
                "Authorization / Bearer token",
            ),
            plain(
                r#"(?i)(?:access[_-]?token|accesstoken)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.]{20,})["']?"#,
                "access_token",
                "high",
                "OAuth access token",
            ),
            plain(
                r#"(?i)(?:refresh[_-]?token|refreshtoken)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.]{20,})["']?"#,
                "refresh_token",
                "high",
                "OAuth refresh token",
            ),
            plain(
                r#"(?i)(?:client[_-]?secret|client_secret)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?"#,
                "client_secret",
                "critical",
                "OAuth client secret",
            ),
            plain(
                r#"(?i)(?:private[_-]?key|private_key)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\/\+=]{40,})["']?"#,
                "private_key",
                "critical",
                "Private key (base64/PEM)",
            ),
            // Real Slack tokens always carry the xox[abprs]- prefix; the earlier
            // "slack-…" alternative matched blog slugs (a 100% false-positive
            // class on content-heavy sites).
            plain(
                r"(?i)xox[baprs]-[a-zA-Z0-9-]{10,}",
                "slack_token",
                "high",
                "Slack token",
            ),
            // Case-sensitive deliberately: (?i) let "gHR_I…" inside a support
            // string register as a token.
            plain(
                r"gh[pousr]_[a-zA-Z0-9_]{36,}",
                "github_token",
                "critical",
                "GitHub token",
            ),
            plain(
                r"(?i)glpat-[a-zA-Z0-9_\-]{20,}",
                "gitlab_token",
                "critical",
                "GitLab personal access token",
            ),
            plain(
                r"(?i)sk_live_[a-zA-Z0-9]{24,}",
                "stripe_secret_key",
                "critical",
                "Stripe secret key (live)",
            ),
            plain(
                r"(?i)sk_test_[a-zA-Z0-9]{24,}",
                "stripe_secret_key_test",
                "medium",
                "Stripe secret key (test)",
            ),
            plain(
                r"(?i)pk_live_[a-zA-Z0-9]{24,}",
                "stripe_publishable_key",
                "low",
                "Stripe publishable key (live)",
            ),
            plain(
                r"(?i)pk_test_[a-zA-Z0-9]{24,}",
                "stripe_publishable_key_test",
                "low",
                "Stripe publishable key (test)",
            ),
            plain(
                r"(?i)sq0atp-[a-zA-Z0-9_\-]{22,}",
                "square_access_token",
                "critical",
                "Square access token",
            ),
            plain(
                r#"(?i)twilio[_-]?account[_-]?sid["']?\s*[:=]\s*["']?(AC[a-zA-Z0-9]{32})["']?"#,
                "twilio_account_sid",
                "high",
                "Twilio Account SID",
            ),
            plain(
                r#"(?i)twilio[_-]?auth[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?"#,
                "twilio_auth_token",
                "critical",
                "Twilio Auth Token",
            ),
            plain(
                r#"(?i)sendgrid[_-]?api[_-]?key["']?\s*[:=]\s*["']?(SG\.[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,})["']?"#,
                "sendgrid_api_key",
                "critical",
                "SendGrid API key",
            ),
            plain(
                r#"(?i)mailgun[_-]?api[_-]?key["']?\s*[:=]\s*["']?(key-[a-zA-Z0-9]{32})["']?"#,
                "mailgun_api_key",
                "critical",
                "Mailgun API key",
            ),
            plain(
                r#"(?i)mandrill[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{32})["']?"#,
                "mandrill_api_key",
                "critical",
                "Mandrill API key",
            ),
            plain(
                r#"(?i)firebase[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "firebase_api_key",
                "medium",
                "Firebase API key",
            ),
            plain(
                r#"(?i)google[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "google_api_key",
                "medium",
                "Google API key",
            ),
            plain(
                r#"(?i)youtube[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "youtube_api_key",
                "medium",
                "YouTube API key",
            ),
            plain(
                r#"(?i)maps[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "google_maps_api_key",
                "medium",
                "Google Maps API key",
            ),
            plain(
                r#"(?i)recaptcha[_-]?secret["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "recaptcha_secret",
                "critical",
                "reCAPTCHA secret key",
            ),
            plain(
                r#"(?i)discord[_-]?bot[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{50,})["']?"#,
                "discord_bot_token",
                "critical",
                "Discord bot token",
            ),
            plain(
                r#"(?i)bot[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{50,})["']?"#,
                "bot_token",
                "high",
                "Generic bot token",
            ),
            plain(
                r#"(?i)heroku[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "heroku_api_key",
                "critical",
                "Heroku API key",
            ),
            plain(
                r#"(?i)digitalocean[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{40,})["']?"#,
                "digitalocean_token",
                "critical",
                "DigitalOcean token",
            ),
            plain(
                r#"(?i)cloudflare[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "cloudflare_api_key",
                "critical",
                "Cloudflare API key",
            ),
            built(
                r#"(?i)cloudflare[_-]?api[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "cloudflare_api_token",
                "critical",
                "Cloudflare API token",
                valid_cloudflare_api_token,
            ),
            plain(
                r#"(?i)cloudflare[_-]?zone[_-]?id["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?"#,
                "cloudflare_zone_id",
                "medium",
                "Cloudflare Zone ID",
            ),
            plain(
                r#"(?i)datadog[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?"#,
                "datadog_api_key",
                "critical",
                "Datadog API key",
            ),
            plain(
                r#"(?i)newrelic[_-]?license[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{40})["']?"#,
                "newrelic_license_key",
                "critical",
                "New Relic license key",
            ),
            plain(
                r#"(?i)PagerDuty[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?"#,
                "pagerduty_token",
                "critical",
                "PagerDuty token",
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

/// A detector whose keyword is the whole rule; the Go original carries no
/// validator either.
#[allow(clippy::expect_used)]
fn plain(
    regex: &str,
    type_name: &'static str,
    severity: &'static str,
    description: &'static str,
) -> Pattern {
    Pattern {
        regex: Regex::new(regex).expect("detector regex"),
        type_name,
        severity,
        description,
        validate: None,
        exclude_context: None,
        body_check: None,
        generic: false,
        claimless: false,
    }
}

fn valid_google_oauth_client_secret(value: &str) -> bool {
    const PREFIX: &str = "GOCSPX-";
    let Some(body) = value.strip_prefix(PREFIX) else {
        return false;
    };
    (20..=60).contains(&body.len()) && is_alnum_dash(body)
}

/// Bounds the scoped token the way the provider issues it: tens of characters
/// from the token alphabet, never a paragraph.
fn valid_cloudflare_api_token(value: &str) -> bool {
    (30..=100).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// The four dash-separated segments: version, app id, numeric id, opaque body.
/// Anything looser turns doc slugs like "xapp-integration" into a finding.
fn valid_slack_app_token(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    if parts.len() != 5 || parts[0] != "xapp" {
        return false;
    }
    if parts[1].len() != 1 || !all_digits(parts[1]) {
        return false;
    }
    let app_id = parts[2];
    if !(9..=14).contains(&app_id.len())
        || !app_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
    {
        return false;
    }
    if !(10..=16).contains(&parts[3].len()) || !all_digits(parts[3]) {
        return false;
    }
    let body = parts[4];
    (32..=70).contains(&body.len()) && is_alnum_dash(body)
}

/// Segment checks make `12345678:AA…` collisions with prose impossible.
fn valid_telegram_bot_token(value: &str) -> bool {
    let Some(colon) = value.find(':') else {
        return false;
    };
    if !(8..=10).contains(&colon) {
        return false;
    }
    if !all_digits(&value[..colon]) {
        return false;
    }
    let rest = &value[colon + 1..];
    rest.len() == 35 && rest.starts_with("AA") && is_alnum_dash(rest)
}

/// Splits the URL after "/webhooks/": a 17-20 digit id, a slash, then the
/// posting token. The regex anchors the host; this keeps doc placeholders out.
fn valid_discord_webhook_url(value: &str) -> bool {
    const MARKER: &str = "/webhooks/";
    let Some(index) = value.find(MARKER) else {
        return false;
    };
    let rest = &value[index + MARKER.len()..];
    let Some(slash) = rest.find('/') else {
        return false;
    };
    if slash == 0 {
        return false;
    }
    let (id, token) = (&rest[..slash], &rest[slash + 1..]);
    if !(17..=20).contains(&id.len()) || !all_digits(id) {
        return false;
    }
    (60..=120).contains(&token.len()) && is_alnum_dash(token)
}

fn valid_mapbox_secret_token(value: &str) -> bool {
    if !value.starts_with("sk.eyJ") {
        return false;
    }
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts[1].len() >= 40
        && parts[2].len() >= 10
        && is_alnum_dash(parts[1])
        && is_alnum_dash(parts[2])
}

fn valid_huggingface_token(value: &str) -> bool {
    value.len() == 37 && value.starts_with("hf_") && is_ascii_alnum(&value[3..])
}

fn valid_huggingface_org_token(value: &str) -> bool {
    const PREFIX: &str = "api_org_";
    value.len() == PREFIX.len() + 34
        && value.starts_with(PREFIX)
        && value[PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_lowercase())
}

/// The opaque body is base64-ish: URL-safe characters and dots.
fn valid_sentry_auth_token(value: &str) -> bool {
    let body = if let Some(rest) = value.strip_prefix("sntrys_") {
        rest
    } else if let Some(rest) = value.strip_prefix("sntryu_") {
        rest
    } else {
        return false;
    };
    if !(40..=400).contains(&body.len()) {
        return false;
    }
    body.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || byte == b'_'
            || byte == b'-'
            || byte == b'+'
            || byte == b'/'
            || byte == b'='
            || byte == b'.'
    })
}

fn valid_brevo_key(value: &str) -> bool {
    let parts: Vec<&str> = value.splitn(3, '-').collect();
    if parts.len() != 3 || (parts[0] != "xkeysib" && parts[0] != "xsmtpsib") {
        return false;
    }
    parts[1].len() == 64
        && is_hex_only(parts[1])
        && parts[2].len() == 16
        && is_ascii_alnum(parts[2])
}

fn valid_resend_token(value: &str) -> bool {
    let Some(body) = value.strip_prefix("re_") else {
        return false;
    };
    if !(24..=80).contains(&body.len()) || !is_ascii_alnum(body) {
        return false;
    }
    let mut digit = false;
    let mut letter = false;
    for byte in body.bytes() {
        if byte.is_ascii_digit() {
            digit = true;
        } else {
            letter = true;
        }
    }
    digit && letter
}

fn valid_aws_access_key_id(value: &str) -> bool {
    if value.len() != 20 {
        return false;
    }
    let prefix = &value[..4];
    if prefix != "AKIA" && prefix != "ASIA" {
        return false;
    }
    value[4..]
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

fn valid_jwt(token: &str) -> bool {
    token.split('.').count() == 3
}

/// 24-char base62 that is not a name: reject the identifier shapes
/// (`key_secret: adminDashboardRefresh`) a bare keyword admits.
fn valid_razorpay_key_secret(value: &str) -> bool {
    value.len() == 24
        && is_ascii_alnum(value)
        && crate::util::has_mixed_character_classes(value)
        && !crate::util::is_identifier_shaped(value)
}
