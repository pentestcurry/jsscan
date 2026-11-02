//! The deterministic public-by-design engine.
//!
//! Ported from `internal/policy/policy.go`. It fills `scan_secrets.policy_status`
//! and it is the one place that decides a finding is *not* worth a reader's time —
//! so it is deliberately boring: no probability, no model, first match wins.
//!
//! Tier 0 strips bundled UI constants (SVG path data, CSS-module class names,
//! webpack map keys, third-party bootstrap config, alphabet tables). Tier A demotes
//! values public by design. Tier B reads decoded structure: a privileged JWT role
//! escalates, an `anon` role waits for a scope bind, an AWS pair reports its account,
//! and a presigned URL splits by lifetime.
//!
//! **One rule is load-bearing throughout:** Tier 0 only ever touches the unnamed
//! `high_entropy_string` family. A typed provider finding is never demoted as noise.

use std::sync::OnceLock;

use regex::Regex;

use crate::introspect::Claims;

pub const STATUS_UNCLASSIFIED: &str = "UNCLASSIFIED";
pub const STATUS_DEMOTED: &str = "DEMOTED_PUBLIC";
pub const STATUS_NEEDS_BIND: &str = "NEEDS_SCOPE_BIND";
pub const STATUS_ESCALATED: &str = "ESCALATED_CRITICAL";
pub const STATUS_INVALID: &str = "INVALID_CHECKSUM";

/// A companion finding from the same body, used to bind composite credentials
/// (`measurement_id` ↔ `api_secret`, `AKIA` ↔ secret access key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub r#type: String,
    pub value: String,
}

/// One stored secret row reduced to what policy reads.
#[derive(Debug, Clone, Default)]
pub struct Finding {
    pub r#type: String,
    pub value: String,
    pub context: String,
    pub source_url: String,
    pub peers: Vec<Peer>,
}

/// The introspection result for the same row.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    pub claims: Claims,
    pub aws_account: String,
    pub gh_checksum: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Result {
    pub status: &'static str,
    pub reason: String,
}

impl Result {
    fn empty() -> Self {
        Self {
            status: "",
            reason: String::new(),
        }
    }

    fn new(status: &'static str, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
        }
    }

    fn is_empty(&self) -> bool {
        self.status.is_empty()
    }
}

#[allow(clippy::expect_used)]
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("policy regex")
}

fn css_module_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^[A-Za-z][\w$-]*__(?:[\w$-]+)(?:__[\w$-]+)*$"))
}

fn module_key_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^m\d+_[\w$.]{4,}$"))
}

fn recaptcha_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^6L[0-9A-Za-z_-]{34,}$"))
}

fn hex32_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^[0-9a-fA-F]{32}$"))
}

fn secret_word_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"(?i)secret|token|password|passwd|credential|api[-_]?key|bearer|session"))
}

fn uuid_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))
}

fn expires_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r#"X-Amz-Expires[="%&]+([0-9]+)"#))
}

/// Run Tier 0 → checksum → Tier A → Tier B; first match wins.
pub fn classify(finding: &Finding, meta: &Meta) -> Result {
    let tier0 = tier0_noise(finding);
    if !tier0.is_empty() {
        return tier0;
    }
    if meta.gh_checksum == "invalid" {
        return Result::new(
            STATUS_INVALID,
            "github classic token CRC32 mismatch — provably fake",
        );
    }
    let tier_a = tier_a_public(finding);
    if !tier_a.is_empty() {
        return tier_a;
    }
    let mut out = tier_b_scoped(finding, meta);
    if out.is_empty() {
        out.status = STATUS_UNCLASSIFIED;
    }
    out
}

/// Only the unnamed high-entropy family is in scope; typed findings are never
/// touched.
fn tier0_noise(finding: &Finding) -> Result {
    if finding.r#type != "high_entropy_string" {
        return Result::empty();
    }
    if finding.context.starts_with("<path") {
        return Result::new(STATUS_DEMOTED, "svg path constant");
    }
    if finding.context.contains("go-mpulse.net/boomerang")
        || finding.context.starts_with("NPRL.registerInlineScript")
        || finding.context.starts_with("HelpCenter.internal")
    {
        return Result::new(STATUS_DEMOTED, "third-party bootstrap config constant");
    }

    let value = finding.value.as_str();
    // Never argue with a value whose own name speaks of a credential.
    if secret_word_re().is_match(value) {
        return Result::empty();
    }

    if let Some(rest) = value.strip_prefix("uuid-") {
        if uuid_re().is_match(rest) {
            return Result::new(STATUS_DEMOTED, "svg/uuid asset constant");
        }
    }
    if value.starts_with("hc-") && value.len() >= 41 {
        return Result::new(STATUS_DEMOTED, "cdn blob hash constant");
    }
    if value.len() >= 20 && css_module_re().is_match(value) {
        return Result::new(STATUS_DEMOTED, "bundled CSS-module class name");
    }
    if module_key_re().is_match(value) {
        return Result::new(STATUS_DEMOTED, "bundled module map key");
    }
    if value.len() >= 26 && alphabet_constant(value) {
        return Result::new(STATUS_DEMOTED, "alphabet constant table");
    }
    Result::empty()
}

/// The lookup alphabets bundlers ship with crypto libraries: a non-decreasing run
/// of 10+, an identical substring repeated three times, or a 10-character code-point
/// ladder. All are astronomically unlikely inside a random token.
fn alphabet_constant(value: &str) -> bool {
    let bytes = value.as_bytes();

    let mut run = 0usize;
    for index in 1..bytes.len() {
        if bytes[index] >= bytes[index - 1] {
            run += 1;
            if run >= 9 {
                return true;
            }
        } else {
            run = 0;
        }
    }

    for width in 2..=12usize {
        if width * 3 > bytes.len() {
            break;
        }
        for start in 0..=(bytes.len() - 3 * width) {
            let first = &bytes[start..start + width];
            if first == &bytes[start + width..start + 2 * width]
                && first == &bytes[start + 2 * width..start + 3 * width]
            {
                return true;
            }
        }
    }

    if bytes.len() >= 10 {
        for start in 0..=(bytes.len() - 10) {
            if (1..10).all(|offset| bytes[start + offset] == bytes[start + offset - 1] + 1) {
                return true;
            }
        }
    }

    false
}

fn tier_a_public(finding: &Finding) -> Result {
    match finding.r#type.as_str() {
        "stripe_publishable_key" | "stripe_publishable_key_test" => {
            return Result::new(
                STATUS_DEMOTED,
                "publishable Stripe key — designed for the browser",
            );
        }
        "ga4_api_secret" => {
            // This type only exists for paired measurement_id + api_secret bodies,
            // which the ingest-side detector guarantees.
            return Result::new(
                STATUS_DEMOTED,
                "GA4 Measurement Protocol secret — public by design",
            );
        }
        _ => {}
    }

    let value = finding.value.as_str();
    if value.starts_with("pk.") && value.len() > 30 && !value.contains(' ') {
        return Result::new(STATUS_DEMOTED, "publishable Mapbox key");
    }
    if finding.r#type == "access_token"
        && uuid_re().is_match(value)
        && finding.context.contains("/web/image/")
        && finding.context.contains("access_token=")
    {
        // Per-attachment capability tokens arrive in the public HTML of the asset
        // they unlock: every browser that received the page already has it.
        return Result::new(
            STATUS_DEMOTED,
            "media capability token shipped in public markup",
        );
    }
    if finding.r#type == "high_entropy_string" && recaptcha_re().is_match(value) {
        return Result::new(STATUS_DEMOTED, "reCAPTCHA site key");
    }
    if finding.r#type == "high_entropy_string" && hex32_re().is_match(value) {
        for peer in &finding.peers {
            if peer.r#type == "algolia_app_id" || peer.value.to_lowercase().contains("algolia") {
                return Result::new(STATUS_DEMOTED, "Algolia search-only key (paired app id)");
            }
        }
    }
    Result::empty()
}

fn tier_b_scoped(finding: &Finding, meta: &Meta) -> Result {
    match finding.r#type.as_str() {
        "supabase_service_role_jwt" => {
            return Result::new(
                STATUS_ESCALATED,
                "service_role JWT — bypasses row-level security",
            );
        }
        "jwt" | "high_entropy_string" => {
            // Role escalation reads decoded claims, never a shape guess.
            if !meta.claims.valid {
                return Result::empty();
            }
            match meta.claims.role.as_str() {
                "service_role" | "admin" | "service-account" | "service_account" => {
                    return Result::new(
                        STATUS_ESCALATED,
                        format!("JWT carries privileged role '{}'", meta.claims.role),
                    );
                }
                "anon" => {
                    return Result::new(
                        STATUS_NEEDS_BIND,
                        "anon role — wait for privileged-endpoint bind",
                    );
                }
                _ => {}
            }
        }
        "aws_access_key_id"
            if contains_peer(&finding.peers, "aws_secret_access_key")
                && !meta.aws_account.is_empty() =>
        {
            return Result::new(
                STATUS_NEEDS_BIND,
                format!(
                    "long-term key pair (account {}) — bind to scope",
                    meta.aws_account
                ),
            );
        }
        "aws_access_key_id" => {}
        "credential_in_url" => return presigned(finding),
        _ => {}
    }
    Result::empty()
}

/// A short-lived GET asset URL is public by design; a long-lived signature is not.
fn presigned(finding: &Finding) -> Result {
    let haystack = format!("{} {}", finding.value, finding.context);
    if !haystack.contains("X-Amz") {
        return Result::empty();
    }
    let seconds = presign_expires(&haystack);
    if seconds > 24 * 3600 {
        return Result::new(
            STATUS_ESCALATED,
            format!("presigned URL lives {}", duration_text(seconds)),
        );
    }
    if seconds > 0 && seconds <= 3600 {
        return Result::new(STATUS_DEMOTED, "short-lived presigned asset URL");
    }
    Result::new(STATUS_NEEDS_BIND, "presigned URL — lifetime unknown")
}

fn presign_expires(haystack: &str) -> i64 {
    expires_re()
        .captures(haystack)
        .and_then(|caps| caps.get(1))
        .and_then(|group| group.as_str().parse::<i64>().ok())
        .unwrap_or(0)
}

/// Format seconds the way Go's `time.Duration.String` does for whole seconds.
fn duration_text(seconds: i64) -> String {
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if hours > 0 {
        format!("{hours}h{minutes}m{secs}s")
    } else if minutes > 0 {
        format!("{minutes}m{secs}s")
    } else {
        format!("{secs}s")
    }
}

fn contains_peer(peers: &[Peer], r#type: &str) -> bool {
    peers.iter().any(|peer| peer.r#type == r#type)
}
