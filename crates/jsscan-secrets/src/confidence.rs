//! Confidence assignment.
//!
//! Ported from `determineConfidence` in `internal/secrets/secrets.go`. Two tables
//! and two entropy bands decide whether a value reads as a credential a reader can
//! trust. The prefix table is the strongest signal (a key that starts with `AKIA`
//! or `ghp_` names its provider); the type table is the second; the entropy bands
//! are the fallback for everything else.

use crate::util::is_hex_only;

/// Prefixes that strongly indicate a real secret.
const HIGH_CONFIDENCE_PREFIXES: &[&str] = &[
    "AKIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "sk_live_", "sk_test_", "xoxb-",
    "xoxp-", "xoxa-", "xoxs-", "xoxr-", "eyJ", "SG.", "key-", "GOCSPX-", "xapp-", "hf_", "sk.eyJ",
    "sntrys_", "sntryu_", "xkeysib-",
];

/// Types that are a credential by construction.
const HIGH_CONFIDENCE_TYPES: &[&str] = &[
    "aws_access_key_id",
    "aws_secret_access_key",
    "github_token",
    "gitlab_token",
    "stripe_secret_key",
    "stripe_secret_key_test",
    "slack_token",
    "sendgrid_api_key",
    "mailgun_api_key",
    "jwt",
    "private_key_pem",
    "ssh_private_key_pem",
    "telegram_bot_token",
    "razorpay_key_secret",
    "supabase_service_role_jwt",
    "resend_token",
];

/// `high` / `medium` / `low`.
pub fn determine_confidence(secret_type: &str, value: &str, entropy: f64) -> &'static str {
    if HIGH_CONFIDENCE_PREFIXES
        .iter()
        .any(|prefix| value.starts_with(prefix))
    {
        return "high";
    }

    if HIGH_CONFIDENCE_TYPES.contains(&secret_type) {
        // Even a high-confidence type has to look random enough.
        return if entropy > 3.5 { "high" } else { "medium" };
    }

    // Entropy bands. Hex tops out near 4.0 bits/char, base64 near 6.0, and
    // alphanumeric near 5.17 — hence the different thresholds.
    if is_hex_only(value) && entropy > 3.5 {
        return "high";
    }
    if is_base64_shaped(value) && entropy > 4.2 {
        return "high";
    }
    if entropy > 4.0 {
        return "high";
    }
    if entropy > 3.0 {
        return "medium";
    }
    "low"
}

/// Drawn only from the base64 alphabet.
fn is_base64_shaped(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'='
        })
}
