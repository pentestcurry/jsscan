//! The bare-token tail of `corePatterns`, plus the PEM and presigned-URL hooks.
//!
//! Ported from `internal/secrets/secrets.go`, source lines ~604-665 and the two
//! entries that carry hooks (`private_key_pem` with `bodyCheck`, the bare `AKIA`
//! entry with `excludeContext`).
//!
//! **Registry order note.** In Go these sit near the end of `corePatterns`. The
//! slice between them (lines ~469-603) is not ported yet, so this module is
//! registered directly after `core` for now. That preserves the ordering that
//! matters — the keyword `sendgrid_api_key` still precedes the bare `SG.` shape,
//! and every entry here is shape-exclusive — but when the middle block lands it
//! must be inserted **before** this module.
//!
//! The hooks are the reason this file exists at all:
//!
//! - `excludeContext`: a match that appears beside `X-Amz-Credential=` is an AWS
//!   presigned URL, not a credential. Its "access key" is part of a URL the
//!   browser was meant to see.
//! - `bodyCheck`: a PEM header alone is not a key. The body must be base64 and
//!   must mix character classes.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::has_mixed_character_classes;

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();

#[allow(clippy::expect_used)]
pub fn core_tail_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            // Case-sensitive deliberately, with a scar: a case-insensitive match
            // reported random characters inside base64 blobs as live AWS key IDs.
            Pattern {
                regex: Regex::new("AKIA[0-9A-Z]{16}").expect("detector regex"),
                type_name: "aws_access_key_id",
                severity: "critical",
                description: "AWS Access Key ID (bare)",
                validate: None,
                exclude_context: Some(
                    Regex::new("X-Amz-Credential=").expect("exclude context regex"),
                ),
                body_check: None,
                generic: false,
                claimless: false,
            },
            Pattern {
                regex: Regex::new(
                    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
                )
                .expect("detector regex"),
                type_name: "private_key_pem",
                severity: "critical",
                description: "Private key (PEM format)",
                validate: None,
                exclude_context: None,
                body_check: Some(has_pem_body),
                generic: false,
                claimless: false,
            },
            plain(
                r"(?:^|[^A-Za-z0-9_\-])(SG\.[A-Za-z0-9_\-]{20,24}\.[A-Za-z0-9_\-]{20,48})(?:[^A-Za-z0-9_\-]|$)",
                "sendgrid_api_key",
                "critical",
                "SendGrid API key (bare)",
            ),
            plain(
                r"shpat_[0-9a-fA-F]{32}",
                "shopify_access_token",
                "critical",
                "Shopify access token",
            ),
            plain(
                r"npm_[a-zA-Z0-9]{36}",
                "npm_token",
                "high",
                "npm access token",
            ),
            plain(
                r"SK[0-9a-fA-F]{32}",
                "twilio_api_key",
                "high",
                "Twilio API key SID",
            ),
            plain(
                r"rk_live_[a-zA-Z0-9]{24,}",
                "stripe_restricted_key",
                "critical",
                "Stripe restricted key",
            ),
            plain(
                r"whsec_[a-zA-Z0-9]{32,}",
                "stripe_webhook_secret",
                "high",
                "Stripe webhook signing secret",
            ),
            Pattern {
                regex: Regex::new(
                    r"-----BEGIN (?:ENCRYPTED PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
                )
                .expect("detector regex"),
                type_name: "private_key_pem",
                severity: "critical",
                description: "Encrypted/PGP private key",
                validate: None,
                exclude_context: None,
                body_check: Some(has_pem_body),
                generic: false,
                claimless: false,
            },
            // Sentry DSNs are sent to every web worker by design; reported low so
            // the listing can be skimmed.
            plain(
                r"https://[0-9a-f]{32}@[a-z.\-]*sentry\.io(?:/\d+)?",
                "sentry_dsn",
                "low",
                "Sentry DSN",
            ),
        ]
    })
}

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

/// A PEM header alone is not a key: the next non-header line must be base64 and
/// must mix character classes.
pub(crate) fn has_pem_body(after: &str) -> bool {
    for line in after.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with("-----") {
            continue;
        }
        if line.len() < 20 || !is_base64_line(line) {
            return false;
        }
        return has_mixed_character_classes(line);
    }
    false
}

fn is_base64_line(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'='
        })
}
