//! The detector discipline, in one place: which types have no read-only verifier, and
//! why.
//!
//! A scanner that probes everything is a scanner that writes to targets. The reason map
//! is how a type says "not here, and here's why" — a webhook is never probed because the
//! only way to know it is live is to fire it, and firing it posts into a third party's
//! automation. The map is data, not documentation, so the tests can hold it to two
//! claims:
//!
//! - **No type is both verifiable and explained.** A contradiction here means one of the
//!   two lists is wrong.
//! - **Every type the engine can produce is verifiable or explained.** A detector that
//!   is neither has no policy at all, which is how a scanner silently gains a probe.
//!
//! The second test also holds the other direction: a verifiable type the engine cannot
//! produce is a probe nobody can reach. Go re-tags a Supabase JWT after detection; that
//! re-tag now runs in the engine, so the list is empty — and stays as a gate for the next
//! type added to the table without a producer.
//!
//! Ported from `internal/secrets/discipline.go` (`noVerifier` only; the bench and
//! validator exemption lists belong to the detector work, not to verification).

/// Types with no read-only verifier, and the reason.
pub const NO_VERIFIER: [(&str, &str); 78] = [
    (
        "cohere_api_key",
        "no read-only identity endpoint is pinned in research 17; the key is detected, not probed",
    ),
    (
        "mistral_api_key",
        "no read-only identity endpoint is pinned in research 17; the key is detected, not probed",
    ),
    (
        "autodesk_client_id",
        "no read-only verifier — the client id is a public identifier, and the provider's only check is a POST that exchanges it for a token",
    ),
    (
        "autodesk_client_secret",
        "no read-only verifier — the provider publishes no GET identity endpoint, and the only check is a POST that exchanges it for a token",
    ),
    (
        "html2pdf_api_key",
        "no read-only verifier — the provider publishes no GET identity endpoint, and the only check is a POST that generates a document",
    ),
    (
        "mailerlite_api_key",
        "no read-only verifier — the provider publishes no GET identity endpoint, and the only check reads the account's campaigns",
    ),
    (
        "convertkit_api_key",
        "no read-only verifier — the provider publishes no GET identity endpoint, and the only check reads the account's subscribers",
    ),
    (
        "zapier_catch_hook",
        "no read-only verifier — the catch-hook URL is the credential, and the only way to know it is live is to fire it, which posts into a third party's automation",
    ),
    (
        "monday_api_token",
        "no read-only verifier — the provider publishes no GET identity endpoint, and the only probe is a POST that queries the account",
    ),
    (
        "gemini_api_key",
        "no read-only identity endpoint — the key only authorises the Gemini API, and the probe would be a paid call",
    ),
    (
        "perplexity_api_key",
        "no read-only identity endpoint — the provider publishes none, and the only probe would be a write",
    ),
    (
        "labelled_credential",
        "no read-only verifier — the provider is unknown, which is the whole point of the type",
    ),
    (
        "linear_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "linear_client_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "bitbucket_client_id",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "bitbucket_client_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "atlassian_api_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "mailchimp_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "intercom_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "hubspot_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "microsoft_teams_webhook",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "age_secret_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "http_basic_auth_header",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "npmrc_auth_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "high_entropy_string",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "google_oauth_client_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "slack_app_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "razorpay_key_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "secret_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "aws_secret_access_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "jwt",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "auth_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "access_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "refresh_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "client_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "private_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "private_key_pem",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "gitlab_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "stripe_publishable_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "stripe_publishable_key_test",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "square_access_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "twilio_account_sid",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "twilio_auth_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "mailgun_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "mandrill_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "firebase_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "youtube_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "google_maps_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "recaptcha_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "discord_bot_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "bot_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "heroku_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "digitalocean_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "cloudflare_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "cloudflare_zone_id",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "datadog_api_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "newrelic_license_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "vault_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "k8s_sa_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "ssh_private_key",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "ssh_private_key_pem",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "password",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "db_password",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "jdbc_password",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "mongodb_password",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "redis_password",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "postgres_password",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "mysql_password",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "google_service_account",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "slack_webhook",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "stripe_webhook_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "sentry_dsn",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "env_fallback_secret",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "sensitive_call_arg",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "credential_in_url",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "credential_context_string",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
];

/// The reason a type has no verifier, or `None` when it has one — or has no policy,
/// which the coverage test forbids.
pub fn no_verifier_reason(type_name: &str) -> Option<&'static str> {
    NO_VERIFIER
        .iter()
        .find(|(name, _)| *name == type_name)
        .map(|(_, reason)| *reason)
}

/// Explained types that are not pattern rows. `labelled_credential` is produced after
/// extraction by the binding-name pass (`contextlabel::extract_with_labels`), so it has
/// no `Pattern` of its own; the list is deliberate and pinned by a test.
pub const NOT_IN_THE_RUST_REGISTRY: [&str; 1] = ["labelled_credential"];

/// Verifiable types the Rust engine cannot produce. Empty: the Supabase `service_role`
/// re-tag now runs in the engine (`extract` → `retag_supabase_service_role`), so every
/// verifier is reachable. The list stays as a gate, because a verifier nobody can reach
/// is dead weight that looks like coverage.
pub const VERIFIABLE_BUT_UNREACHABLE: [&str; 0] = [];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry;
    use crate::verify::{is_verifiable, VERIFIABLE};

    fn registry_has(type_name: &str) -> bool {
        registry()
            .iter()
            .any(|pattern| pattern.type_name == type_name)
    }

    /// Can the engine ever emit this type — from a pattern row or as a post-detection
    /// upgrade?
    fn engine_produces(type_name: &str) -> bool {
        registry_has(type_name)
            || crate::engine::RETAGGED_TYPES.contains(&type_name)
            || type_name == crate::contextlabel::LABELLED_CREDENTIAL_TYPE
    }

    #[test]
    fn no_type_is_both_verifiable_and_explained() {
        for (type_name, _) in NO_VERIFIER {
            assert!(
                !is_verifiable(type_name),
                "{type_name} is both verifiable and explained"
            );
        }
    }

    #[test]
    fn every_reason_is_a_reason() {
        for (type_name, reason) in NO_VERIFIER {
            assert!(
                reason.len() > 20,
                "{type_name} has a reason that explains nothing: {reason:?}"
            );
        }
    }

    #[test]
    fn every_registry_type_is_verifiable_or_explained() {
        let uncovered: Vec<&str> = registry()
            .iter()
            .map(|pattern| pattern.type_name)
            .filter(|type_name| {
                !is_verifiable(type_name) && no_verifier_reason(type_name).is_none()
            })
            .collect();
        assert!(
            uncovered.is_empty(),
            "a detector with no verifier and no reason is a probe waiting to happen: {uncovered:?}"
        );
    }

    #[test]
    fn explained_types_the_registry_does_not_produce_are_named() {
        let missing: Vec<&str> = NO_VERIFIER
            .iter()
            .map(|(type_name, _)| *type_name)
            .filter(|type_name| !registry_has(type_name))
            .collect();
        assert_eq!(missing, NOT_IN_THE_RUST_REGISTRY);
    }

    #[test]
    fn a_verifiable_type_the_engine_cannot_produce_is_recorded() {
        let unreachable: Vec<&str> = VERIFIABLE
            .iter()
            .copied()
            .filter(|type_name| !engine_produces(type_name))
            .collect();
        assert_eq!(
            unreachable, VERIFIABLE_BUT_UNREACHABLE,
            "a verifiable type the engine cannot produce is a probe nobody can reach: \
             port the producer or record it here"
        );
    }
}
