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
//! Ported from `internal/secrets/discipline.go` and `discipline_test.go`: the
//! verifier exemption list was already ported; the bench and validator lists
//! are now ported with the tests that hold them.

/// The ceiling on the bench exemption list. Ported from `maxNoBenchRow` in the
/// Go test: it only ever shrinks — a detector that gains a bench row leaves the
/// list — so the list is pinned at or below the Go ceiling rather than grown.
pub const MAX_NO_BENCH_ROW: usize = 49;

pub fn no_bench_row_reason(type_name: &str) -> Option<&'static str> {
    NO_BENCH_ROW
        .iter()
        .find(|(name, _)| *name == type_name)
        .map(|(_, reason)| *reason)
}

pub fn no_validator_reason(type_name: &str) -> Option<&'static str> {
    NO_VALIDATOR
        .iter()
        .find(|(name, _)| *name == type_name)
        .map(|(_, reason)| *reason)
}

/// Types the self-bench corpus does not exercise, and why.
///
/// Ported from `noBenchRow` in `internal/secrets/discipline.go`.
pub const NO_BENCH_ROW: [(&str, &str); 45] = [
    (
        "labelled_credential",
        "the corpus cannot produce a label — the rule needs the syntax tree, which the bench has no way to give it",
    ),
    (
        "age_secret_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "secret_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "aws_secret_access_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "auth_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "access_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "refresh_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "client_secret",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "private_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "github_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "stripe_secret_key_test",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "stripe_publishable_key_test",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "square_access_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "twilio_account_sid",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "twilio_auth_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "mailgun_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "mandrill_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "firebase_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "google_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "youtube_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "google_maps_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "recaptcha_secret",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "discord_bot_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "bot_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "heroku_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "digitalocean_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "cloudflare_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "cloudflare_zone_id",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "datadog_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "newrelic_license_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "vault_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "k8s_sa_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "ssh_private_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "password",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "db_password",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "jdbc_password",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "database_url",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "anthropic_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "shopify_access_token",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "twilio_api_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "stripe_restricted_key",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "stripe_webhook_secret",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "sentry_dsn",
        "grandfathered — the corpus exercises the class, not this type",
    ),
    (
        "credential_context_string",
        "grandfathered — the corpus exercises the class, not this type",
    ),
];

/// Types with no shape validator, and why.
///
/// Ported from `noValidator` in `internal/secrets/discipline.go`.
pub const NO_VALIDATOR: [(&str, &str); 70] = [
    (
        "labelled_credential",
        "the rule is the validator — the label and the shape gate are what decide",
    ),
    (
        "api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "secret_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "aws_secret_access_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "auth_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "access_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "refresh_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "client_secret",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "private_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "private_key_pem",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "slack_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "github_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "gitlab_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "stripe_secret_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "stripe_secret_key_test",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "stripe_publishable_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "stripe_publishable_key_test",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "square_access_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "twilio_account_sid",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "twilio_auth_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "sendgrid_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "mailgun_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "mandrill_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "firebase_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "google_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "youtube_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "google_maps_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "recaptcha_secret",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "discord_bot_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "bot_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "heroku_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "digitalocean_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "cloudflare_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "cloudflare_zone_id",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "datadog_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "newrelic_license_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "vault_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "k8s_sa_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "ssh_private_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "ssh_private_key_pem",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "jdbc_password",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "mongodb_password",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "redis_password",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "postgres_password",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "mysql_password",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "database_url",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "anthropic_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "openai_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "google_service_account",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "slack_webhook",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "shopify_access_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "npm_token",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "twilio_api_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "stripe_restricted_key",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "stripe_webhook_secret",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "sentry_dsn",
        "grandfathered — the regex is already a distinctive shape, and this detector predates the validator rule",
    ),
    (
        "env_fallback_secret",
        "claimless supplement — it only claims values no other detector named",
    ),
    (
        "supabase_service_role_jwt",
        "re-typed from the pattern that produces it — the shape validator runs there",
    ),
    (
        "jwt_signing_secret",
        "re-typed from the pattern that produces it — the shape validator runs there",
    ),
    (
        "firebase_service_account",
        "multi-field window detector — the four-marker co-occurrence is the shape rule, not a single-value validator",
    ),
    (
        "stripe_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "github_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "shopify_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "twilio_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "sendgrid_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "mailchimp_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "hubspot_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "intercom_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "zendesk_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
    (
        "salesforce_bearer_token",
        "re-typed from bearer_token — the shape validator runs there",
    ),
];

/// Types with no read-only verifier, and the reason.
pub const NO_VERIFIER: [(&str, &str); 90] = [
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
        "azure_storage_account_key",
        "no read-only verifier — a storage key proves itself only by touching the account, which is a write-path decision, not a probe",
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
        "stripe_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "github_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "shopify_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "twilio_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "sendgrid_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "mailchimp_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "hubspot_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "intercom_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "zendesk_bearer_token",
        "no read-only identity endpoint — the provider does not publish one, or the only probe would be a write",
    ),
    (
        "salesforce_bearer_token",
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
    (
        "firebase_service_account",
        "no read-only verifier — the only check is an OAuth2 token exchange, which is a write",
    ),
    (
        "database_connection_string",
        "no read-only verifier — no safe probe exists for a production database",
    ),
    (
        "jwt_signing_secret",
        "no read-only verifier — the value is a signing key, and the only check is minting a token",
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
pub const NOT_IN_THE_RUST_REGISTRY: [&str; 13] = [
    "labelled_credential",
    "stripe_bearer_token",
    "github_bearer_token",
    "shopify_bearer_token",
    "twilio_bearer_token",
    "sendgrid_bearer_token",
    "mailchimp_bearer_token",
    "hubspot_bearer_token",
    "intercom_bearer_token",
    "zendesk_bearer_token",
    "salesforce_bearer_token",
    "firebase_service_account",
    "jwt_signing_secret",
];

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
