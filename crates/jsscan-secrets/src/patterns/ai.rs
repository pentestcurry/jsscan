//! The AI and model-provider batch.
//!
//! Ported from `internal/secrets/patterns_ai.go`. Each shape was read out of the
//! provider's own detector: the prefix is exclusive, so the regex is the rule
//! and the validator checks the length the provider documents.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::util::is_lower_hex;

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();

pub fn ai_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            built(
                r"\bsk-or-v1-[0-9a-f]{64}\b",
                "openrouter_api_key",
                "critical",
                "OpenRouter API key",
                valid_openrouter_key,
            ),
            built(
                r"\bgsk_[A-Za-z0-9]{52}\b",
                "groq_api_key",
                "critical",
                "Groq API key",
                valid_groq_key,
            ),
            built(
                r"\bxai-[0-9A-Za-z_]{80}\b",
                "xai_api_key",
                "critical",
                "xAI API key",
                valid_xai_key,
            ),
            built(
                r"\br8_[0-9A-Za-z\-_]{37}\b",
                "replicate_api_token",
                "critical",
                "Replicate API token",
                valid_replicate_token,
            ),
            built(
                r"\bpplx-[a-zA-Z0-9]{48}\b",
                "perplexity_api_key",
                "high",
                "Perplexity API key",
                valid_perplexity_key,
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

/// The prefix plus 64 hex.
fn valid_openrouter_key(value: &str) -> bool {
    value.len() == 73 && value.starts_with("sk-or-v1-") && is_lower_hex(&value[9..])
}

/// The prefix plus the 52 characters the provider issues.
fn valid_groq_key(value: &str) -> bool {
    value.len() == 56 && value.starts_with("gsk_")
}

/// The prefix plus the 80 characters the provider issues.
fn valid_xai_key(value: &str) -> bool {
    value.len() == 84 && value.starts_with("xai-")
}

/// The prefix plus the 37 characters.
fn valid_replicate_token(value: &str) -> bool {
    value.len() == 40 && value.starts_with("r8_")
}

/// The prefix plus the 48 characters.
fn valid_perplexity_key(value: &str) -> bool {
    value.len() == 53 && value.starts_with("pplx-")
}
