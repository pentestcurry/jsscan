//! Opt-in active verification: turning "looks like a GitHub token" into "this
//! GitHub token works".
//!
//! The pass is deliberately narrow. Only read-only provider endpoints, only for
//! credentials a detector already found, one credential placement per request, and a
//! hard cap on attempts. A webhook is never probed: the only way to know it is live is
//! to fire it, and firing it is a write.
//!
//! Three rules carry the weight, and each exists because the alternative was measured:
//!
//! - **A bare 401 is not a verdict.** A provider may answer 401 for a live key whose
//!   scope is too narrow, or for a request the provider considers malformed. A rejection
//!   is only claimed when the provider's own error body says so (`FailureBody`), or when
//!   the body is pinned-empty. Everything else is `inconclusive`, which a caller must
//!   not render as "dead".
//! - **A missing context is reported, not guessed.** Algolia's key names no host, Okta's
//!   token names no org, and PostHog's key names no instance. A check that needs one
//!   returns `context missing: <key>` without issuing a request.
//! - **A credential that is itself a URL is allowlisted.** A Discord webhook URL is
//!   attacker-controlled, so the probe refuses any host outside Discord's own. The same
//!   reasoning bounds the Supabase project ref and the Algolia application id: a crafted
//!   value must not be able to aim the scanner at an arbitrary address.
//!
//! The transport is injected; this crate owns no HTTP client, exactly like the DNS and
//! evidence crates. Bodies are capped by the transport at [`BODY_CAP`]. Concurrency
//! ([`CONCURRENCY`]) and the per-provider gap ([`PROVIDER_GAP_MS`]) are the runner's
//! obligation: this module is synchronous, so its tests never sleep and a caller that
//! wants a worker pool can own the pacing.
//!
//! Ported from `internal/secrets/verify.go` and `verify_table.go`.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use base64::Engine;

pub use crate::verify_aws::Timestamp;

/// A provider-defined context a check cannot run without.
pub type Context = HashMap<String, String>;

/// One (type, value) pair the verifier may probe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidate {
    pub type_name: String,
    pub value: String,
    /// The paired secret for credentials that cannot be checked alone. AWS is the one
    /// case today: an access key id on its own cannot be signed with.
    pub secret: String,
    /// Context the value does not encode: Algolia's app id, Okta's org host, PostHog's
    /// instance, Grafana's host.
    pub context: Context,
}

/// The outcome of one check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    pub type_name: String,
    pub value: String,
    /// `false` covers both "rejected" and "inconclusive". Callers must not read it as
    /// evidence the credential is dead without looking at `detail`.
    pub verified: bool,
    /// A short human note (status, condition). Never the credential itself.
    pub detail: String,
}

/// One outbound probe, as the transport receives it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// One response. The transport is responsible for honouring [`BODY_CAP`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The HTTP seam. `None` means the request itself failed; an HTTP error status is a
/// response, not a failure.
pub trait Transport {
    fn send(&mut self, request: &ProbeRequest) -> Option<ProbeResponse>;
}

/// The TCP seam for `database_url`, kept separate because that check opens no HTTP
/// request and must go through the SSRF guard.
pub trait Dialer {
    fn connect(&mut self, host: &str, port: &str) -> bool;
}

/// Most probes one pass may issue.
pub const MAX_CHECKS: usize = 50;
/// Most response bytes a transport may return to a check.
pub const BODY_CAP: usize = 8 * 1024;
/// The runner's worker count.
pub const CONCURRENCY: usize = 5;
/// The runner's minimum gap between requests to one provider.
pub const PROVIDER_GAP_MS: u64 = 250;

const GITHUB_USER_URL: &str = "https://api.github.com/user";
const GITLAB_USER_URL: &str = "https://gitlab.com/api/v4/user";
const OPENROUTER_KEY_URL: &str = "https://openrouter.ai/api/v1/key";
const GROQ_MODELS_URL: &str = "https://api.groq.com/openai/v1/models";
const XAI_KEY_URL: &str = "https://api.x.ai/v1/api-key";
const REPLICATE_PREDICTIONS_URL: &str = "https://api.replicate.com/v1/predictions";
const CONTENTFUL_ME_URL: &str = "https://api.contentful.com/users/me";
const DOPPLER_ME_URL: &str = "https://api.doppler.com/v3/me";
const AIRTABLE_WHOAMI_URL: &str = "https://api.airtable.com/v0/meta/whoami";
const NOTION_ME_URL: &str = "https://api.notion.com/v1/users/me";
const NOTION_USERS_URL: &str = "https://api.notion.com/v1/users";
const DATADOG_VALIDATE_URL: &str = "https://api.datadoghq.com/api/v1/validate";
const SUPABASE_PROJECTS_URL: &str = "https://api.supabase.com/v1/projects";
const APOLLO_USERS_URL: &str = "https://api.apollo.io/api/v1/users/me";
const BITLY_USER_URL: &str = "https://api-ssl.bitly.com/v4/user";
const MIRO_ME_URL: &str = "https://api.miro.com/v1/users/me";
const FIGMA_ME_URL: &str = "https://api.figma.com/v1/me";
const CLERK_INSTANCE_URL: &str = "https://api.clerk.com/v1/instance";
const OPENAI_MODELS_URL: &str = "https://api.openai.com/v1/models";
const SENDGRID_PROFILE_URL: &str = "https://api.sendgrid.com/v3/user/profile";
const ANTHROPIC_MODELS_URL: &str = "https://api.anthropic.com/v1/models";
const MAILGUN_DOMAINS_URL: &str = "https://api.mailgun.net/v3/domains";
const PDFSHIFT_USAGE_URL: &str = "https://api.pdfshift.io/v3/credits/usage";
const PDFLAYER_CREDITS_URL: &str = "https://api.pdflayer.com/api/credits";
const NPM_USER_URL: &str = "https://registry.npmjs.org/-/npm/v1/user";
const HUGGINGFACE_WHOAMI_URL: &str = "https://huggingface.co/api/whoami-v2";
const DEEPSEEK_BALANCE_URL: &str = "https://api.deepseek.com/user/balance";
const VERCEL_USER_URL: &str = "https://api.vercel.com/www/user";
const NETLIFY_USER_URL: &str = "https://api.netlify.com/api/v1/user";
const SENTRY_ORGANIZATIONS_URL: &str = "https://sentry.io/api/0/organizations/";
const BREVO_ACCOUNT_URL: &str = "https://api.brevo.com/v3/account";
const RESEND_DOMAINS_URL: &str = "https://api.resend.com/domains";
const PAGERDUTY_USERS_ME_URL: &str = "https://api.pagerduty.com/users/me";
const CIRCLECI_USERS_ME_URL: &str = "https://circleci.com/api/v2/me";
const MAPBOX_TOKENS_URL: &str = "https://api.mapbox.com/tokens/v2?access_token=";
const TELEGRAM_GET_ME_PREFIX: &str = "https://api.telegram.org/bot";
const BUILDKITE_USER_URL: &str = "https://api.buildkite.com/v2/user";
const BITRISE_ME_URL: &str = "https://api.bitrise.io/v0.1/me";
const MISTRAL_MODELS_URL: &str = "https://api.mistral.ai/v1/models";
const COHERE_MODELS_URL: &str = "https://api.cohere.com/v1/models";
/// The Firestore REST root; the project id from context and the pinned
/// database path are appended per check.
const FIRESTORE_DOCUMENTS_BASE: &str = "https://firestore.googleapis.com/v1/projects";
/// The documented PAT validation path for Docker Hub.
const DOCKERHUB_LOGIN_URL: &str = "https://hub.docker.com/v2/users/login";
/// Google OAuth2 tokeninfo: the token goes in the access_token query parameter.
const GOOGLE_TOKENINFO_URL: &str = "https://www.googleapis.com/oauth2/v1/tokeninfo";
/// Cloudflare's purpose-built API-token verify route.
const CLOUDFLARE_VERIFY_URL: &str = "https://api.cloudflare.com/client/v4/user/tokens/verify";
/// Discord's bot identity GET; the token goes in the Authorization header.
const DISCORD_USERS_ME_URL: &str = "https://discord.com/api/v10/users/@me";

const SLACK_AUTH_TEST_URL: &str = "https://slack.com/api/auth.test";
const STRIPE_CHARGES_URL: &str = "https://api.stripe.com/v1/charges?limit=1";
const GOOGLE_GEOCODE_URL: &str = "https://maps.googleapis.com/maps/api/geocode/json?address=1600+Amphitheatre+Parkway,+Mountain+View,+CA";
const TWILIO_ACCOUNTS_PREFIX: &str = "https://api.twilio.com/2010-04-01/Accounts/";

/// Discord's own hosts. A webhook URL is the credential, so the probe refuses any
/// address a crafted value might name.
const DISCORD_PROBE_HOSTS: [&str; 4] = [
    "https://discord.com/",
    "https://discordapp.com/",
    "https://ptb.discord.com/",
    "https://canary.discord.com/",
];

/// The decisive failure bodies, each the provider's own error shape.
pub const FAILURE_FIXTURES: [(&str, &str); 11] = [
    (
        "pagerduty_token",
        r#"{"error":{"message":"Invalid Input Provided"}}"#,
    ),
    (
        "circleci_token",
        r#"{ "message" : "You must log in first." }"#,
    ),
    (
        "grafana_service_account_token",
        r#"{"message":"Unauthorized"}"#,
    ),
    // npm's measured failure body is empty; the empty fixture is a pin too.
    ("npm_token", ""),
    (
        "contentful_personal_access_token",
        r#"{"message":"An access token is required.","sys":{"id":"AccessTokenInvalid","type":"Error"}}"#,
    ),
    (
        "okta_api_token",
        r#"{"errorCode":"E0000011","errorSummary":"Invalid Token provided"}"#,
    ),
    (
        "firebase_web_api_key",
        r#"{"error":{"code":400,"message":"API_KEY_INVALID","status":"INVALID_ARGUMENT"}}"#,
    ),
    (
        "anthropic_api_key",
        r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#,
    ),
    (
        "google_oauth_token",
        r#"{"error":"invalid_token","error_description":"Invalid Value"}"#,
    ),
    (
        "cloudflare_api_token",
        r#"{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"messages":[],"result":null}"#,
    ),
    (
        "discord_bot_token",
        r#"{"message":"401: Unauthorized","code":0}"#,
    ),
];

/// Rows whose provider error body the research has not pinned, and why. They must not
/// claim "rejected" from an unverified shape.
///
/// **Divergence from Go, recorded rather than smoothed:** `unpinnedFailureBodies` in
/// `verify_table.go` lists only PostHog, while the table sets `FailureBodyUnpinned` on
/// four rows (DeepSeek, Vercel and Netlify too). The port lists all four, because the
/// list exists to say why a row cannot claim rejection and three of them would otherwise
/// have no reason at all.
pub const UNPINNED_FAILURE_BODIES: [(&str, &str); 9] = [
    (
        "posthog_api_key",
        "note 26 names a PostHog error body but does not pin its shape",
    ),
    (
        "deepseek_api_key",
        "research 17 pins the identity endpoint, not its failure body",
    ),
    (
        "vercel_api_token",
        "the measured failure answer is a status, not a pinned body",
    ),
    (
        "netlify_access_token",
        "the measured failure answer is a status, not a pinned body",
    ),
    (
        "firebase_database_url",
        "no 401/403 body has been captured from RTDB; a status alone is inconclusive",
    ),
    (
        "buildkite_api_token",
        "Buildkite's 401 body shape is not pinned in the research",
    ),
    (
        "bitrise_personal_access_token",
        "Bitrise's 401 body shape is not pinned in the research",
    ),
    (
        "mistral_api_key",
        "the models endpoint is documented; its 401 body is not pinned",
    ),
    (
        "cohere_api_key",
        "the models endpoint is documented; its 401 body is not pinned",
    ),
];

/// Rows whose provider reference URL the research does not pin.
pub const UNPINNED_DOC_URLS: [(&str, &str); 1] = [(
    "contentful_personal_access_token",
    "note 26 records the measured body but no source URL",
)];

/// Every type the pass may probe: the table's types plus the special shapes.
pub const VERIFIABLE: [&str; 65] = [
    "github_token",
    "slack_token",
    "stripe_secret_key",
    "stripe_secret_key_test",
    "stripe_restricted_key",
    "google_api_key",
    "aws_access_key_id",
    "algolia_admin_key",
    "pagerduty_token",
    "posthog_api_key",
    "circleci_token",
    "grafana_service_account_token",
    "deepseek_api_key",
    "vercel_api_token",
    "huggingface_org_token",
    "okta_api_token",
    "netlify_access_token",
    "twilio_api_key",
    "openai_api_key",
    "anthropic_api_key",
    "sendgrid_api_key",
    "shopify_access_token",
    "npm_token",
    "database_url",
    "telegram_bot_token",
    "discord_webhook_url",
    "mapbox_secret_token",
    "huggingface_token",
    "sentry_auth_token",
    "brevo_api_key",
    "resend_token",
    "supabase_service_role_jwt",
    "github_fine_grained_pat",
    "gitlab_routable_pat",
    "notion_api_token",
    "datadog_access_token",
    "openrouter_api_key",
    "groq_api_key",
    "xai_api_key",
    "replicate_api_token",
    "contentful_personal_access_token",
    "doppler_token",
    "airtable_personal_access_token",
    "mailgun_private_key",
    "supabase_project_key",
    "notion_integration_secret",
    "apollo_api_key",
    "bitly_access_token",
    "miro_api_token",
    "figma_personal_access_token",
    "clerk_secret_key",
    "pdfshift_api_key",
    "pdflayer_api_key",
    "firebase_database_url",
    "buildkite_api_token",
    "bitrise_personal_access_token",
    "mistral_api_key",
    "cohere_api_key",
    "firebase_web_api_key",
    "auth0_client_secret",
    "dockerhub_access_token",
    // The 2026-11 token batch: Google OAuth access tokens verify through
    // tokeninfo, Cloudflare API tokens through the purpose-built verify
    // route, Discord bot tokens through users/@me, and the Datadog API key
    // shares the validate endpoint its access token already uses.
    "google_oauth_token",
    "cloudflare_api_token",
    "discord_bot_token",
    "datadog_api_key",
];

/// Is this detector type covered by the active verifier?
pub fn is_verifiable(type_name: &str) -> bool {
    VERIFIABLE.contains(&type_name)
}

/// How a check's endpoint is built.
#[derive(Debug, Clone, Copy)]
pub enum Endpoint {
    /// A fixed provider endpoint.
    Fixed(&'static str),
    /// Built from the credential itself (Mapbox, Telegram, Discord).
    FromValue(fn(&str) -> String),
    /// Built from the context (Algolia, Okta, PostHog, Grafana).
    FromContext(fn(&Context) -> String),
}

/// One read-only verification probe.
///
/// The table covers only plain shapes: a GET (never a write), one credential placement,
/// and a status-code verdict with a pinned failure discriminator. Providers whose
/// verdict needs body parsing (Google's maps status, Slack's `ok`), a request body,
/// signed requests (AWS) or a non-HTTPS probe (`database_url`) live in [`check`].
#[derive(Debug, Clone)]
pub struct Check {
    pub types: &'static [&'static str],
    /// `GET` unless stated; `HEAD` is the only other verb allowed.
    pub method: &'static str,
    pub endpoint: Endpoint,
    pub auth_header: &'static str,
    pub auth_prefix: &'static str,
    pub basic_user: &'static str,
    pub query_param: &'static str,
    pub headers: &'static [(&'static str, &'static str)],
    /// Statuses that mean live. Empty means 200 only.
    pub success: &'static [u16],
    pub allowed_prefixes: &'static [&'static str],
    pub require_ok_true: bool,
    /// A 401/403 whose body contains this text is live but scope-restricted.
    pub restricted_body: &'static str,
    /// The decisive failure discriminator. An empty string means the default rule.
    pub failure_body: &'static str,
    /// A non-success status with an empty body is a rejection; any other body is
    /// inconclusive.
    pub failure_body_empty: bool,
    /// The provider has a failure body the research has not pinned.
    pub failure_body_unpinned: bool,
    /// Statuses that are credential verdicts regardless of body (Anthropic:
    /// 401 and 404; its 400 and 429 stay inconclusive).
    pub failure_statuses: &'static [u16],
    /// A success status must also carry a body containing at least one marker —
    /// tokeninfo's account claims, Datadog's `"valid"`, Cloudflare's
    /// `"status":"active"`. A bare 200 without it is inconclusive.
    pub success_body_any: &'static [&'static str],
    pub doc_url: &'static str,
    pub require_context: &'static [&'static str],
    pub context_headers: &'static [(&'static str, &'static str)],
}

impl Check {
    pub const fn new(types: &'static [&'static str], endpoint: Endpoint) -> Self {
        Self {
            types,
            method: "",
            endpoint,
            auth_header: "",
            auth_prefix: "",
            basic_user: "",
            query_param: "",
            headers: &[],
            success: &[],
            allowed_prefixes: &[],
            require_ok_true: false,
            restricted_body: "",
            failure_body: "",
            failure_body_empty: false,
            failure_body_unpinned: false,
            failure_statuses: &[],
            success_body_any: &[],
            doc_url: "",
            require_context: &[],
            context_headers: &[],
        }
    }

    pub const fn bearer(mut self, header: &'static str) -> Self {
        self.auth_header = header;
        self.auth_prefix = "Bearer ";
        self
    }

    pub const fn header(mut self, name: &'static str) -> Self {
        self.auth_header = name;
        self
    }

    pub const fn prefix(mut self, prefix: &'static str) -> Self {
        self.auth_prefix = prefix;
        self
    }

    pub const fn static_headers(
        mut self,
        headers: &'static [(&'static str, &'static str)],
    ) -> Self {
        self.headers = headers;
        self
    }

    pub const fn basic(mut self, user: &'static str) -> Self {
        self.basic_user = user;
        self
    }

    pub const fn query(mut self, name: &'static str) -> Self {
        self.query_param = name;
        self
    }

    pub const fn success(mut self, statuses: &'static [u16]) -> Self {
        self.success = statuses;
        self
    }

    pub const fn allow(mut self, prefixes: &'static [&'static str]) -> Self {
        self.allowed_prefixes = prefixes;
        self
    }

    pub const fn require_ok_true(mut self) -> Self {
        self.require_ok_true = true;
        self
    }

    pub const fn restricted(mut self, body: &'static str) -> Self {
        self.restricted_body = body;
        self
    }

    pub const fn failure(mut self, body: &'static str) -> Self {
        self.failure_body = body;
        self
    }

    pub const fn failure_empty(mut self) -> Self {
        self.failure_body_empty = true;
        self
    }

    pub const fn failure_unpinned(mut self) -> Self {
        self.failure_body_unpinned = true;
        self
    }

    pub const fn failure_statuses(mut self, statuses: &'static [u16]) -> Self {
        self.failure_statuses = statuses;
        self
    }

    pub const fn success_body_any(mut self, markers: &'static [&'static str]) -> Self {
        self.success_body_any = markers;
        self
    }

    pub const fn doc(mut self, url: &'static str) -> Self {
        self.doc_url = url;
        self
    }

    pub const fn requires(mut self, keys: &'static [&'static str]) -> Self {
        self.require_context = keys;
        self
    }

    pub const fn context_headers(
        mut self,
        headers: &'static [(&'static str, &'static str)],
    ) -> Self {
        self.context_headers = headers;
        self
    }
}

/// The `(scheme, host)` a context URL names, lowercased and without a trailing dot.
fn context_host(raw: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?.trim_end_matches('.').to_lowercase();
    Some((parsed.scheme().to_lowercase(), host))
}

fn okta_endpoint(context: &Context) -> String {
    let raw = context
        .get("okta_domain")
        .map(|value| value.trim())
        .unwrap_or("");
    let base = raw.strip_suffix('/').unwrap_or(raw);
    // Okta is SaaS: the org lives under okta.com. The value comes from bundle
    // text, so a crafted context must not aim the SSWS request elsewhere.
    let Some((scheme, host)) = context_host(base) else {
        return String::new();
    };
    if scheme != "https" || !host.ends_with(".okta.com") {
        return String::new();
    }
    format!("{base}/api/v1/users/me")
}

fn posthog_endpoint(context: &Context) -> String {
    let raw = context
        .get("posthog_host")
        .map(|value| value.trim())
        .unwrap_or("");
    let base = raw.strip_suffix('/').unwrap_or(raw);
    let Some((scheme, host)) = context_host(base) else {
        return String::new();
    };
    // A self-hosted instance is legitimate; the vendor's own site is not a stack.
    if (scheme != "https" && scheme != "http") || host == "posthog.com" {
        return String::new();
    }
    format!("{base}/api/users/@me/")
}

fn grafana_endpoint(context: &Context) -> String {
    let raw = context
        .get("grafana_host")
        .map(|value| value.trim())
        .unwrap_or("");
    let base = raw.strip_suffix('/').unwrap_or(raw);
    let Some((scheme, host)) = context_host(base) else {
        return String::new();
    };
    // Self-hosted Grafana is the normal case; the vendor's own host is never one.
    if (scheme != "https" && scheme != "http")
        || host == "grafana.com"
        || host.ends_with(".grafana.com")
    {
        return String::new();
    }
    format!("{base}/api/user")
}

fn algolia_endpoint(context: &Context) -> String {
    let app = context
        .get("app_id")
        .map(|value| value.trim())
        .unwrap_or("");
    // The app id is the host label; anything but uppercase letters and digits would let
    // a crafted context aim the probe elsewhere.
    if app.is_empty()
        || app.len() > 16
        || !app
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return String::new();
    }
    format!("https://{app}.algolia.net/1/keys")
}

fn mapbox_endpoint(value: &str) -> String {
    format!("{MAPBOX_TOKENS_URL}{}", query_escape(value))
}

fn telegram_endpoint(value: &str) -> String {
    format!("{TELEGRAM_GET_ME_PREFIX}{value}/getMe")
}

fn discord_endpoint(value: &str) -> String {
    value.to_string()
}

/// The check table. Kept as one ordered list so a provider appears once and the
/// well-formedness test can say so.
pub fn table() -> &'static [Check] {
    static TABLE: OnceLock<Vec<Check>> = OnceLock::new();
    TABLE.get_or_init(|| {
        vec![
            Check::new(
                &["github_token", "github_fine_grained_pat"],
                Endpoint::Fixed(GITHUB_USER_URL),
            )
            .bearer("Authorization")
            .static_headers(&[("Accept", "application/vnd.github+json")]),
            Check::new(&["gitlab_routable_pat"], Endpoint::Fixed(GITLAB_USER_URL))
                .header("PRIVATE-TOKEN"),
            Check::new(&["openrouter_api_key"], Endpoint::Fixed(OPENROUTER_KEY_URL))
                .bearer("Authorization"),
            Check::new(&["groq_api_key"], Endpoint::Fixed(GROQ_MODELS_URL)).bearer("Authorization"),
            Check::new(&["xai_api_key"], Endpoint::Fixed(XAI_KEY_URL)).bearer("Authorization"),
            Check::new(
                &["replicate_api_token"],
                Endpoint::Fixed(REPLICATE_PREDICTIONS_URL),
            )
            .bearer("Authorization"),
            Check::new(
                &["contentful_personal_access_token"],
                Endpoint::Fixed(CONTENTFUL_ME_URL),
            )
            .bearer("Authorization")
            .failure("AccessTokenInvalid"),
            Check::new(&["doppler_token"], Endpoint::Fixed(DOPPLER_ME_URL)).bearer("Authorization"),
            Check::new(
                &["airtable_personal_access_token"],
                Endpoint::Fixed(AIRTABLE_WHOAMI_URL),
            )
            .bearer("Authorization"),
            Check::new(&["notion_api_token"], Endpoint::Fixed(NOTION_ME_URL))
                .bearer("Authorization")
                .static_headers(&[("Notion-Version", "2022-06-28")]),
            Check::new(
                &["datadog_access_token"],
                Endpoint::Fixed(DATADOG_VALIDATE_URL),
            )
            .header("DD-API-KEY"),
            // The API key shares the validate endpoint but its contract is
            // stricter: 200 must carry "valid", anything else is inconclusive.
            Check::new(&["datadog_api_key"], Endpoint::Fixed(DATADOG_VALIDATE_URL))
                .header("DD-API-KEY")
                .success_body_any(&["\"valid\""])
                .doc("https://docs.datadoghq.com/api/latest/authentication/"),
            Check::new(
                &["supabase_project_key"],
                Endpoint::Fixed(SUPABASE_PROJECTS_URL),
            )
            .bearer("Authorization"),
            Check::new(&["apollo_api_key"], Endpoint::Fixed(APOLLO_USERS_URL)).header("x-api-key"),
            Check::new(&["bitly_access_token"], Endpoint::Fixed(BITLY_USER_URL))
                .bearer("Authorization"),
            Check::new(&["miro_api_token"], Endpoint::Fixed(MIRO_ME_URL))
                .bearer("Authorization")
                .static_headers(&[("Accept", "application/json")]),
            Check::new(
                &["figma_personal_access_token"],
                Endpoint::Fixed(FIGMA_ME_URL),
            )
            .header("X-Figma-Token"),
            Check::new(&["clerk_secret_key"], Endpoint::Fixed(CLERK_INSTANCE_URL))
                .bearer("Authorization"),
            Check::new(&["openai_api_key"], Endpoint::Fixed(OPENAI_MODELS_URL))
                .bearer("Authorization"),
            Check::new(&["sendgrid_api_key"], Endpoint::Fixed(SENDGRID_PROFILE_URL))
                .bearer("Authorization"),
            Check::new(
                &["anthropic_api_key"],
                Endpoint::Fixed(ANTHROPIC_MODELS_URL),
            )
            .header("x-api-key")
            .static_headers(&[("anthropic-version", "2023-06-01")])
            // Anthropic checks auth before request shape: 401 and 404 are
            // credential verdicts, while 400 and 429 stay inconclusive. The
            // authentication_error body remains the pinned failure marker.
            .failure("authentication_error")
            .failure_statuses(&[401, 404])
            .doc("https://docs.anthropic.com/en/api/getting-started"),
            Check::new(
                &["notion_integration_secret"],
                Endpoint::Fixed(NOTION_USERS_URL),
            )
            .bearer("Authorization")
            .static_headers(&[("Notion-Version", "2022-06-28")])
            // Notion answers 401 for a bad key and 403 for a live one whose integration
            // may not read this endpoint; both mean the key works.
            .success(&[200, 403]),
            Check::new(
                &["mailgun_private_key"],
                Endpoint::Fixed(MAILGUN_DOMAINS_URL),
            )
            .basic("api"),
            Check::new(&["pdfshift_api_key"], Endpoint::Fixed(PDFSHIFT_USAGE_URL)).basic("api"),
            Check::new(&["pdflayer_api_key"], Endpoint::Fixed(PDFLAYER_CREDITS_URL))
                .query("access_key"),
            Check::new(&["npm_token"], Endpoint::Fixed(NPM_USER_URL))
                .bearer("Authorization")
                // The measured unauthenticated answer is a 401 with an empty body.
                .failure_empty()
                .doc("https://pnpm.io/pnpr/endpoints"),
            Check::new(
                &["huggingface_token", "huggingface_org_token"],
                Endpoint::Fixed(HUGGINGFACE_WHOAMI_URL),
            )
            .bearer("Authorization"),
            Check::new(&["deepseek_api_key"], Endpoint::Fixed(DEEPSEEK_BALANCE_URL))
                .bearer("Authorization")
                .failure_unpinned(),
            Check::new(&["vercel_api_token"], Endpoint::Fixed(VERCEL_USER_URL))
                .bearer("Authorization")
                .failure_unpinned(),
            Check::new(&["okta_api_token"], Endpoint::FromContext(okta_endpoint))
                .requires(&["okta_domain"])
                .header("Authorization")
                .prefix("SSWS ")
                .failure("E0000011")
                .doc("https://developer.okta.com/docs/guides/create-an-api-token/main/"),
            Check::new(&["netlify_access_token"], Endpoint::Fixed(NETLIFY_USER_URL))
                .bearer("Authorization")
                .failure_unpinned()
                .doc("https://open-api.netlify.com/"),
            Check::new(
                &["sentry_auth_token"],
                Endpoint::Fixed(SENTRY_ORGANIZATIONS_URL),
            )
            .bearer("Authorization"),
            Check::new(&["brevo_api_key"], Endpoint::Fixed(BREVO_ACCOUNT_URL)).header("api-key"),
            Check::new(&["resend_token"], Endpoint::Fixed(RESEND_DOMAINS_URL))
                .bearer("Authorization")
                // A sending-only key is refused by /domains by scope, not by liveness.
                .restricted("restricted"),
            Check::new(
                &["mapbox_secret_token"],
                Endpoint::FromValue(mapbox_endpoint),
            ),
            Check::new(
                &["telegram_bot_token"],
                Endpoint::FromValue(telegram_endpoint),
            )
            .require_ok_true(),
            Check::new(
                &["discord_webhook_url"],
                Endpoint::FromValue(discord_endpoint),
            )
            .allow(&DISCORD_PROBE_HOSTS),
            Check::new(
                &["algolia_admin_key"],
                Endpoint::FromContext(algolia_endpoint),
            )
            .requires(&["app_id"])
            .header("X-Algolia-API-Key")
            .context_headers(&[("X-Algolia-Application-Id", "app_id")]),
            Check::new(
                &["pagerduty_token"],
                Endpoint::Fixed(PAGERDUTY_USERS_ME_URL),
            )
            .header("Authorization")
            .prefix("Token token=")
            .static_headers(&[("Accept", "application/vnd.pagerduty+json;version=2")])
            .failure(r#""error""#)
            .doc("https://docs.pagerduty.com/developer/api/reference/rest/users/get-current-user"),
            Check::new(&["circleci_token"], Endpoint::Fixed(CIRCLECI_USERS_ME_URL))
                .header("Circle-Token")
                .failure("You must log in first")
                .doc("https://circleci.com/docs/api/v2/"),
            Check::new(
                &["posthog_api_key"],
                Endpoint::FromContext(posthog_endpoint),
            )
            .requires(&["posthog_host"])
            .bearer("Authorization")
            // Note 26 names a PostHog error body but does not pin its shape, so a 401
            // stays inconclusive until a capture exists.
            .failure_unpinned()
            .doc("https://posthog.com/docs/api/personal-api-keys"),
            Check::new(
                &["grafana_service_account_token"],
                Endpoint::FromContext(grafana_endpoint),
            )
            .requires(&["grafana_host"])
            .bearer("Authorization")
            .failure(r#""message""#)
            .doc("https://grafana.com/docs/grafana/latest/administration/service-accounts/"),
            Check::new(
                &["firebase_database_url"],
                Endpoint::FromValue(firebase_database_endpoint),
            )
            // A 200 means the database answered anonymously: the impact, not just
            // the URL. No failure body is pinned yet, so a 401 stays inconclusive.
            .failure_unpinned()
            .doc("https://firebase.google.com/docs/database/rest/retrieve-data"),
            Check::new(
                &["buildkite_api_token"],
                Endpoint::Fixed(BUILDKITE_USER_URL),
            )
            .bearer("Authorization")
            // Buildkite's 401 body is not pinned in the research, so a bare
            // rejection status stays inconclusive rather than claiming dead.
            .failure_unpinned()
            .doc("https://buildkite.com/docs/apis/rest-api"),
            Check::new(
                &["bitrise_personal_access_token"],
                Endpoint::Fixed(BITRISE_ME_URL),
            )
            // Bitrise documents the token as a bare Authorization value — no
            // Bearer prefix.
            .header("Authorization")
            // Bitrise's 401 body is not pinned in the research.
            .failure_unpinned()
            .doc("https://devcenter.bitrise.io/en/apis/api-overview"),
            Check::new(&["mistral_api_key"], Endpoint::Fixed(MISTRAL_MODELS_URL))
            .bearer("Authorization")
            // The 401 body is not pinned in the research.
            .failure_unpinned()
            .doc("https://docs.mistral.ai/api/"),
            Check::new(&["cohere_api_key"], Endpoint::Fixed(COHERE_MODELS_URL))
            .bearer("Authorization")
            // The 401 body is not pinned in the research.
            .failure_unpinned()
            .doc("https://docs.cohere.com/reference/list-models"),
            Check::new(
                &["firebase_web_api_key"],
                Endpoint::FromContext(firestore_documents_endpoint),
            )
            .query("key")
            .requires(&["firebase_project"])
            // Firestore answers an invalid key with a 400 API_KEY_INVALID body —
            // decisive. A live key against a locked database answers 403
            // PERMISSION_DENIED, which matches no failure marker and stays
            // inconclusive: the key works, the data does not.
            .failure("API_KEY_INVALID")
            .doc("https://firebase.google.com/docs/firestore/reference/rest"),
            Check::new(
                &["google_oauth_token"],
                Endpoint::Fixed(GOOGLE_TOKENINFO_URL),
            )
            .query("access_token")
            // A live token returns the account claims; a bare 200 without them
            // is inconclusive rather than live. invalid_token is the documented
            // invalid-credential body.
            .success_body_any(&["\"email\"", "\"user_id\""])
            .failure("invalid_token")
            .doc("https://developers.google.com/identity/protocols/oauth2/web-server"),
            Check::new(
                &["cloudflare_api_token"],
                Endpoint::Fixed(CLOUDFLARE_VERIFY_URL),
            )
            .bearer("Authorization")
            // Only an active token is live; a disabled or expired one answers
            // 200 with a different status and stays inconclusive. Cloudflare
            // wraps every answer in a success envelope; an invalid token
            // answers 401 with success:false, so that marker is decisive.
            .success_body_any(&["\"status\":\"active\"", "\"status\": \"active\""])
            .failure(r#""success":false"#)
            .doc(
                "https://developers.cloudflare.com/api/operations/user-api-tokens-verify-api-token",
            ),
            Check::new(
                &["discord_bot_token"],
                Endpoint::Fixed(DISCORD_USERS_ME_URL),
            )
            .header("Authorization")
            .prefix("Bot ")
            .failure("401: Unauthorized")
            .doc("https://discord.com/developers/docs/topics/oauth2"),
        ]
    })
}

/// The RTDB read-only probe. The endpoint builder re-validates the host, so a
/// crafted value can never aim the request at another address.
/// The Firestore read probe: the project id comes from the credential's context
/// and becomes a URL path label, so it must look like a Firebase project id —
/// anything else returns no endpoint rather than aiming the probe elsewhere.
fn firestore_documents_endpoint(context: &Context) -> String {
    let project = context
        .get("firebase_project")
        .map(|value| value.trim())
        .unwrap_or("");
    let valid = project.len() >= 3
        && project.len() <= 30
        && project.starts_with(|c: char| c.is_ascii_lowercase())
        && project
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !valid {
        return String::new();
    }
    format!("{FIRESTORE_DOCUMENTS_BASE}/{project}/databases/(default)/documents")
}

fn firebase_database_endpoint(value: &str) -> String {
    if !crate::patterns::core_mid::valid_firebase_database_url(value) {
        return String::new();
    }
    format!("{}/.json?shallow=true", value.trim_end_matches('/'))
}

fn index() -> &'static HashMap<&'static str, usize> {
    static INDEX: OnceLock<HashMap<&'static str, usize>> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut map = HashMap::new();
        for (position, check) in table().iter().enumerate() {
            for type_name in check.types {
                map.insert(*type_name, position);
            }
        }
        map
    })
}

/// The table row that owns this type, if any.
pub fn verifier_for(type_name: &str) -> Option<&'static Check> {
    index().get(type_name).map(|position| &table()[*position])
}

/// Run the bounded pass: dedupe, drop unverifiable types, cap at [`MAX_CHECKS`], and
/// probe what remains.
pub fn verify_all(
    candidates: &[Candidate],
    transport: &mut dyn Transport,
    dialer: &mut dyn Dialer,
) -> Vec<Verdict> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique: Vec<&Candidate> = Vec::new();
    for candidate in candidates {
        if !is_verifiable(&candidate.type_name) || candidate.value.is_empty() {
            continue;
        }
        let key = format!("{}\u{0}{}", candidate.type_name, candidate.value);
        if !seen.insert(key) {
            continue;
        }
        unique.push(candidate);
        if unique.len() >= MAX_CHECKS {
            break;
        }
    }

    unique
        .into_iter()
        .map(|candidate| {
            let (verified, detail) = check(candidate, transport, dialer);
            Verdict {
                type_name: candidate.type_name.clone(),
                value: candidate.value.clone(),
                verified,
                detail,
            }
        })
        .collect()
}

/// Probe one candidate. The table owns the plain shapes; the match below is the
/// remaining provider-specific ones.
pub fn check(
    candidate: &Candidate,
    transport: &mut dyn Transport,
    dialer: &mut dyn Dialer,
) -> (bool, String) {
    if let Some(table_check) = verifier_for(&candidate.type_name) {
        return run_check(table_check, &candidate.value, &candidate.context, transport);
    }

    match candidate.type_name.as_str() {
        "aws_access_key_id" => {
            if candidate.secret.is_empty() {
                // An access key id alone cannot be signed with, so there is nothing to
                // ask AWS — reported as inconclusive rather than guessed at.
                return (
                    false,
                    "aws_secret_access_key not found in same body — cannot verify without both parts"
                        .to_string(),
                );
            }
            crate::verify_aws::verify_pair(
                &candidate.value,
                &candidate.secret,
                transport,
                Timestamp::now(),
            )
        }

        "slack_token" => {
            // auth.test only accepts the bot/user/app token families — a value
            // outside them cannot be a live Slack credential.
            let lower = candidate.value.to_ascii_lowercase();
            if !(lower.starts_with("xoxb-")
                || lower.starts_with("xoxp-")
                || lower.starts_with("xoxs-")
                || lower.starts_with("xoxapp-"))
            {
                return (false, "token prefix has no read-only check".to_string());
            }
            let request = ProbeRequest {
                method: "POST".to_string(),
                url: SLACK_AUTH_TEST_URL.to_string(),
                headers: vec![
                    (
                        "Authorization".to_string(),
                        format!("Bearer {}", candidate.value),
                    ),
                    (
                        "Content-Type".to_string(),
                        "application/json; charset=utf-8".to_string(),
                    ),
                ],
                body: Vec::new(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            let ok = response.status == 200 && json_has_ok_true(&response.body);
            (ok, probe_note(response.status))
        }

        "stripe_secret_key" | "stripe_secret_key_test" | "stripe_restricted_key" => {
            let request = ProbeRequest {
                method: "GET".to_string(),
                url: STRIPE_CHARGES_URL.to_string(),
                headers: vec![(
                    "Authorization".to_string(),
                    format!("Basic {}", basic_auth(&candidate.value, "")),
                )],
                body: Vec::new(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            (response.status == 200, probe_note(response.status))
        }

        "google_api_key" => {
            // Read-only geocode ping; the key-restriction response is the verdict: a 200
            // with OK/ZERO_RESULTS means the key is live and unrestricted enough for
            // Maps. REQUEST_DENIED means restricted or dead.
            let request = ProbeRequest {
                method: "GET".to_string(),
                url: format!("{GOOGLE_GEOCODE_URL}&key={}", candidate.value),
                headers: Vec::new(),
                body: Vec::new(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            match json_path(&response.body, "status").as_str() {
                "OK" | "ZERO_RESULTS" => {
                    let status = json_path(&response.body, "status");
                    (true, format!("maps status {status}"))
                }
                "REQUEST_DENIED" => (false, "request_denied (restricted or dead)".to_string()),
                other => {
                    if response.status == 200 {
                        (false, format!("inconclusive ({other})"))
                    } else {
                        (false, probe_note(response.status))
                    }
                }
            }
        }

        "twilio_api_key" => {
            let request = ProbeRequest {
                method: "GET".to_string(),
                url: format!("{TWILIO_ACCOUNTS_PREFIX}{}.json", candidate.value),
                headers: vec![(
                    "Authorization".to_string(),
                    format!("Basic {}", basic_auth(&candidate.value, "")),
                )],
                body: Vec::new(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            (response.status == 200, probe_note(response.status))
        }

        "shopify_access_token" => {
            // Shopify tokens are shop-scoped: the shop hostname is not in the token.
            // Without it this cannot be verified, so it reports that rather than probing
            // a guessed shop and returning a misleading false negative.
            if candidate.secret.is_empty() {
                return (
                    false,
                    "shop hostname required (set Candidate.Secret to the myshopify.com host)"
                        .to_string(),
                );
            }
            let request = ProbeRequest {
                method: "GET".to_string(),
                url: format!("https://{}/admin/api/2024-01/shop.json", candidate.secret),
                headers: vec![(
                    "X-Shopify-Access-Token".to_string(),
                    candidate.value.clone(),
                )],
                body: Vec::new(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            (response.status == 200, probe_note(response.status))
        }

        "supabase_service_role_jwt" => {
            // The REST root answers 200 to an accepted key and 401 once revoked — no
            // table is read. The host comes from the token's own ref/iss claim.
            let Some(project) = supabase_project_ref(&candidate.value) else {
                return (false, "no project ref in token".to_string());
            };
            let request = ProbeRequest {
                method: "GET".to_string(),
                url: format!("https://{project}.supabase.co/rest/v1/"),
                headers: vec![
                    ("apikey".to_string(), candidate.value.clone()),
                    (
                        "Authorization".to_string(),
                        format!("Bearer {}", candidate.value),
                    ),
                ],
                body: Vec::new(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            (response.status == 200, probe_note(response.status))
        }

        "database_url" => database_reachable(&candidate.value, dialer),

        "auth0_client_secret" => {
            // The client-credentials exchange at the tenant's own /oauth/token.
            // Auth0 answers invalid_client for a bad pair and unauthorized_client
            // for a real pair whose client lacks the grant — the second still
            // proves the secret is live. The domain is bundle-derived context, so
            // it is pinned to *.auth0.com before anything is dialed.
            let domain = candidate
                .context
                .get("auth0_domain")
                .map(|value| value.trim())
                .unwrap_or("");
            let client_id = candidate
                .context
                .get("auth0_client_id")
                .map(|value| value.trim())
                .unwrap_or("");
            if domain.is_empty() || client_id.is_empty() {
                return (
                    false,
                    "context missing: auth0_domain/auth0_client_id".to_string(),
                );
            }
            if !auth0_domain_allowed(domain) {
                return (false, "auth0_domain is not an auth0.com tenant".to_string());
            }
            let body = format!(
                "grant_type=client_credentials&client_id={}&client_secret={}",
                query_escape(client_id),
                query_escape(&candidate.value)
            );
            let request = ProbeRequest {
                method: "POST".to_string(),
                url: format!("{}/oauth/token", domain.trim_end_matches('/')),
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )],
                body: body.into_bytes(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            if response.status == 200 {
                return (true, "token issued".to_string());
            }
            match json_path(&response.body, "error").as_str() {
                "invalid_client" => (false, probe_note(response.status)),
                "unauthorized_client" => {
                    (true, "credentials accepted; grant not enabled".to_string())
                }
                _ => (
                    false,
                    format!("inconclusive ({})", probe_note(response.status)),
                ),
            }
        }

        "dockerhub_access_token" => {
            // POST /v2/users/login with the PAT as the basic-auth password mints
            // a JWT — the documented validation path. The username is not
            // encoded in the token, so the context facet must supply it.
            let username = candidate
                .context
                .get("dockerhub_username")
                .map(|value| value.trim())
                .unwrap_or("");
            if username.is_empty() {
                return (false, "context missing: dockerhub_username".to_string());
            }
            let request = ProbeRequest {
                method: "POST".to_string(),
                url: DOCKERHUB_LOGIN_URL.to_string(),
                headers: vec![(
                    "Authorization".to_string(),
                    format!("Basic {}", basic_auth(username, &candidate.value)),
                )],
                body: Vec::new(),
            };
            let Some(response) = transport.send(&request) else {
                return (false, "network error".to_string());
            };
            if response.status == 200 && !json_path(&response.body, "token").is_empty() {
                return (true, "login token issued".to_string());
            }
            (
                false,
                format!("inconclusive ({})", probe_note(response.status)),
            )
        }

        _ => (false, "unsupported type".to_string()),
    }
}

/// Execute one table row.
pub fn run_check(
    check: &Check,
    value: &str,
    context: &Context,
    transport: &mut dyn Transport,
) -> (bool, String) {
    for key in check.require_context {
        if context
            .get(*key)
            .map(|value| value.trim().is_empty())
            .unwrap_or(true)
        {
            return (false, format!("context missing: {key}"));
        }
    }
    if !check.allowed_prefixes.is_empty()
        && !check
            .allowed_prefixes
            .iter()
            .any(|prefix| value.starts_with(prefix))
    {
        return (false, "host not allowed".to_string());
    }

    let mut url = match check.endpoint {
        Endpoint::Fixed(url) => url.to_string(),
        Endpoint::FromValue(builder) => builder(value),
        Endpoint::FromContext(builder) => builder(context),
    };
    if url.is_empty() {
        return (false, "no endpoint".to_string());
    }
    if !check.query_param.is_empty() {
        let separator = if url.contains('?') { '&' } else { '?' };
        url.push(separator);
        url.push_str(&query_escape(check.query_param));
        url.push('=');
        url.push_str(&query_escape(value));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    if !check.basic_user.is_empty() {
        headers.push((
            "Authorization".to_string(),
            format!("Basic {}", basic_auth(check.basic_user, value)),
        ));
    } else if !check.auth_header.is_empty() {
        headers.push((
            check.auth_header.to_string(),
            format!("{}{value}", check.auth_prefix),
        ));
    }
    for (name, header_value) in check.headers {
        headers.push((name.to_string(), header_value.to_string()));
    }
    for (header, key) in check.context_headers {
        if let Some(value) = context
            .get(*key)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        {
            headers.push((header.to_string(), value.to_string()));
        }
    }

    let method = if check.method.is_empty() {
        "GET"
    } else {
        check.method
    };
    let request = ProbeRequest {
        method: method.to_string(),
        url,
        headers,
        body: Vec::new(),
    };
    let Some(response) = transport.send(&request) else {
        return (false, "network error".to_string());
    };
    let body = String::from_utf8_lossy(&response.body);

    if check.require_ok_true {
        return if response.status == 200 && json_has_ok_true(&response.body) {
            (true, probe_note(response.status))
        } else {
            (false, probe_note(response.status))
        };
    }

    let success: &[u16] = if check.success.is_empty() {
        &[200]
    } else {
        check.success
    };
    if success.contains(&response.status) {
        if !check.success_body_any.is_empty()
            && !check
                .success_body_any
                .iter()
                .any(|marker| body.contains(marker))
        {
            return (
                false,
                "inconclusive (success body missing marker)".to_string(),
            );
        }
        return (true, probe_note(response.status));
    }
    if !check.restricted_body.is_empty()
        && matches!(response.status, 401 | 403)
        && body.contains(check.restricted_body)
    {
        return (true, "live but scope-restricted".to_string());
    }
    if check.failure_statuses.contains(&response.status) {
        return (false, probe_note(response.status));
    }
    if check.failure_body_unpinned {
        return (false, "inconclusive (failure body unpinned)".to_string());
    }
    if check.failure_body_empty {
        return if body.trim().is_empty() {
            (false, probe_note(response.status))
        } else {
            (false, "inconclusive (unexpected error body)".to_string())
        };
    }
    if !check.failure_body.is_empty() {
        return if body.contains(check.failure_body) {
            (false, probe_note(response.status))
        } else {
            (
                false,
                format!("inconclusive ({})", probe_note(response.status)),
            )
        };
    }
    (false, probe_note(response.status))
}

/// Pins the tenant domain the Auth0 check dials to Auth0's own suffix. The
/// value comes from bundle text, so without this a crafted context could aim
/// the client-credentials POST at an arbitrary host.
fn auth0_domain_allowed(domain: &str) -> bool {
    let host = url::Url::parse(domain)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_string))
        .unwrap_or_else(|| domain.to_string());
    host.trim_end_matches('.')
        .to_lowercase()
        .ends_with(".auth0.com")
}

fn database_reachable(raw_url: &str, dialer: &mut dyn Dialer) -> (bool, String) {
    let Ok(parsed) = url::Url::parse(raw_url) else {
        return (false, "unparseable url".to_string());
    };
    let Some(host) = parsed.host_str() else {
        return (false, "unparseable url".to_string());
    };
    if host.is_empty() {
        return (false, "unparseable url".to_string());
    }
    let port = match parsed.port() {
        Some(port) => port.to_string(),
        None => match parsed.scheme() {
            "postgres" | "postgresql" => "5432".to_string(),
            "mysql" => "3306".to_string(),
            "mongodb" | "mongodb+srv" => "27017".to_string(),
            _ => return (false, "unknown scheme".to_string()),
        },
    };
    if dialer.connect(host, &port) {
        (true, format!("tcp {port} accepted"))
    } else {
        (false, "connect failed".to_string())
    }
}

/// The short note a status maps to, as Go words it.
pub fn probe_note(status: u16) -> String {
    match status {
        200 => "http 200".to_string(),
        401 | 403 => "rejected by provider".to_string(),
        other => format!("http {other}"),
    }
}

fn json_has_ok_true(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("ok").and_then(|ok| ok.as_bool()))
        .unwrap_or(false)
}

fn json_path(body: &[u8], field: &str) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get(field)
                .and_then(|field| field.as_str())
                .map(|field| field.to_string())
        })
        .unwrap_or_default()
}

fn basic_auth(user: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
}

fn query_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Decode a JWT payload and return one string claim.
///
/// Only the payload is read — no signature check, because the job is to label and route
/// the value, not to establish that it is live. The same helper backs the verifier's
/// Supabase project ref and the engine's `service_role` re-tag.
pub fn jwt_claim_string(token: &str, claim: &str) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return String::new();
    }
    let Ok(payload) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]) else {
        return String::new();
    };
    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&payload) else {
        return String::new();
    };
    claims
        .get(claim)
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string()
}

/// A numeric JWT claim (`exp`, `iat`, `nbf`). Absent or non-numeric claims
/// report `None` so callers can tell "no exp" from "exp: 0".
pub fn jwt_claim_i64(token: &str, claim: &str) -> Option<i64> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get(claim)?.as_i64()
}

/// The project label from a service-role JWT: `ref` when present, else the host in
/// `iss`. Either way it must look like a Supabase project id, so a crafted token cannot
/// point the probe at an arbitrary host.
fn supabase_project_ref(token: &str) -> Option<String> {
    let reference = jwt_claim_string(token, "ref");
    if valid_supabase_ref(&reference) {
        return Some(reference);
    }
    let issuer = jwt_claim_string(token, "iss");
    if !issuer.is_empty() {
        if let Ok(parsed) = url::Url::parse(&issuer) {
            if let Some(host) = parsed.host_str() {
                if let Some(reference) = host.strip_suffix(".supabase.co") {
                    if valid_supabase_ref(reference) {
                        return Some(reference.to_string());
                    }
                }
            }
        }
    }
    None
}

fn valid_supabase_ref(reference: &str) -> bool {
    (10..=30).contains(&reference.len())
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        respond: F,
        requests: Vec<ProbeRequest>,
    }

    impl<F> Fake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        fn new(respond: F) -> Self {
            Self {
                respond,
                requests: Vec::new(),
            }
        }
    }

    impl<F> Transport for Fake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        fn send(&mut self, request: &ProbeRequest) -> Option<ProbeResponse> {
            self.requests.push(request.clone());
            (self.respond)(request)
        }
    }

    struct RefusingDialer;

    impl Dialer for RefusingDialer {
        fn connect(&mut self, _host: &str, _port: &str) -> bool {
            false
        }
    }

    fn header<'a>(request: &'a ProbeRequest, name: &str) -> &'a str {
        request
            .headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .unwrap_or("")
    }

    fn ok(status: u16) -> Option<ProbeResponse> {
        Some(ProbeResponse {
            status,
            body: Vec::new(),
        })
    }

    #[test]
    fn the_table_is_well_formed() {
        let mut seen: HashSet<&'static str> = HashSet::new();
        for check in table() {
            assert!(!check.types.is_empty(), "a check has no types");
            if let Endpoint::Fixed(url) = check.endpoint {
                assert!(!url.is_empty(), "a fixed endpoint is empty");
            }
            assert!(
                check.method.is_empty() || check.method == "GET" || check.method == "HEAD",
                "method {:?} is not read-only",
                check.method
            );
            for &type_name in check.types {
                assert!(
                    is_verifiable(type_name),
                    "table type {type_name} is not in VERIFIABLE"
                );
                assert!(seen.insert(type_name), "type {type_name} appears twice");
                if !check.failure_body.is_empty() {
                    assert!(
                        FAILURE_FIXTURES
                            .iter()
                            .any(|(fixture, _)| *fixture == type_name),
                        "{type_name} has a failure body and no fixture"
                    );
                }
                if check.failure_body_unpinned {
                    assert!(
                        UNPINNED_FAILURE_BODIES
                            .iter()
                            .any(|(fixture, _)| *fixture == type_name),
                        "{type_name} is unpinned and not listed"
                    );
                }
                if !check.failure_body.is_empty() && check.doc_url.is_empty() {
                    assert!(
                        UNPINNED_DOC_URLS
                            .iter()
                            .any(|(fixture, _)| *fixture == type_name),
                        "{type_name} has a failure body and no doc url, and is not listed"
                    );
                }
            }
        }
        for type_name in [
            "github_token",
            "gitlab_routable_pat",
            "openrouter_api_key",
            "airtable_personal_access_token",
        ] {
            assert!(
                verifier_for(type_name).is_some(),
                "migrated type {type_name} is missing from the index"
            );
        }
    }

    #[test]
    fn the_runner_places_the_credential_and_maps_status() {
        let check = Check::new(&["test_key"], Endpoint::Fixed("https://probe.test"))
            .bearer("Authorization");
        let mut fake = Fake::new(|request: &ProbeRequest| {
            if header(request, "Authorization") == "Bearer live-key" {
                ok(200)
            } else {
                ok(401)
            }
        });

        let (verified, detail) = run_check(&check, "live-key", &Context::new(), &mut fake);
        assert!(verified, "{detail}");
        assert_eq!(detail, "http 200");
        assert_eq!(
            header(&fake.requests[0], "Authorization"),
            "Bearer live-key"
        );

        let (verified, detail) = run_check(&check, "dead-key", &Context::new(), &mut fake);
        assert!(!verified);
        assert_eq!(detail, "rejected by provider");
    }

    #[test]
    fn the_success_set_query_param_and_basic_auth_are_honoured() {
        let mut forbidden = Fake::new(|_request: &ProbeRequest| ok(403));
        let check = Check::new(&["notion_like"], Endpoint::Fixed("https://probe.test"))
            .success(&[200, 403]);
        let (verified, _) = run_check(&check, "live-key", &Context::new(), &mut forbidden);
        assert!(verified, "403 is live when the row says so");

        let mut query = Fake::new(|request: &ProbeRequest| {
            if request.url.contains("access_key=query-key") {
                ok(200)
            } else {
                ok(401)
            }
        });
        let check =
            Check::new(&["query_like"], Endpoint::Fixed("https://probe.test")).query("access_key");
        let (verified, _) = run_check(&check, "query-key", &Context::new(), &mut query);
        assert!(verified);

        let mut basic = Fake::new(|request: &ProbeRequest| {
            let expected = format!("Basic {}", basic_auth("api", "basic-key"));
            if header(request, "Authorization") == expected {
                ok(200)
            } else {
                ok(401)
            }
        });
        let check = Check::new(&["basic_like"], Endpoint::Fixed("https://probe.test")).basic("api");
        let (verified, _) = run_check(&check, "basic-key", &Context::new(), &mut basic);
        assert!(verified);
    }

    #[test]
    fn a_missing_context_is_reported_without_a_request() {
        let check = Check::new(
            &["ctx_like"],
            Endpoint::FromContext(|context| {
                context
                    .get("app_id")
                    .map(|app| format!("https://probe.test/{app}/keys"))
                    .unwrap_or_default()
            }),
        )
        .requires(&["app_id"])
        .header("X-API-Key")
        .context_headers(&[("X-App-Id", "app_id")]);
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));

        let (verified, detail) = run_check(&check, "secret", &Context::new(), &mut fake);
        assert!(!verified);
        assert_eq!(detail, "context missing: app_id");
        assert!(fake.requests.is_empty(), "a missing context still probed");

        let mut context = Context::new();
        context.insert("app_id".to_string(), "APP1234567".to_string());
        let (verified, _) = run_check(&check, "secret", &context, &mut fake);
        assert!(verified);
        assert_eq!(fake.requests[0].url, "https://probe.test/APP1234567/keys");
        assert_eq!(header(&fake.requests[0], "X-App-Id"), "APP1234567");
        assert_eq!(header(&fake.requests[0], "X-API-Key"), "secret");
    }

    #[test]
    fn algolia_needs_its_application_id_and_refuses_a_crafted_one() {
        let mut fake = Fake::new(|request: &ProbeRequest| {
            if header(request, "X-Algolia-API-Key") == "admin-key"
                && header(request, "X-Algolia-Application-Id") == "APP1234567"
            {
                ok(200)
            } else {
                ok(401)
            }
        });

        let mut context = Context::new();
        context.insert("app_id".to_string(), "APP1234567".to_string());
        let candidates = vec![
            Candidate {
                type_name: "algolia_admin_key".to_string(),
                value: "admin-key".to_string(),
                context,
                ..Default::default()
            },
            Candidate {
                type_name: "algolia_admin_key".to_string(),
                value: "no-context".to_string(),
                ..Default::default()
            },
        ];
        let verdicts = verify_all(&candidates, &mut fake, &mut RefusingDialer);
        assert_eq!(verdicts.len(), 2);
        assert!(verdicts[0].verified);
        assert_eq!(verdicts[1].detail, "context missing: app_id");
        assert_eq!(fake.requests.len(), 1, "the no-context row must not probe");

        for (crafted, expected) in [
            ("app.low", "no endpoint"),
            ("abcdefghijklmnopq", "no endpoint"),
            // Present but empty is the same as absent: the check runs first.
            ("", "context missing: app_id"),
        ] {
            let mut context = Context::new();
            context.insert("app_id".to_string(), crafted.to_string());
            let (verified, detail) = run_check(
                verifier_for("algolia_admin_key").expect("row"),
                "key",
                &context,
                &mut fake,
            );
            assert!(!verified, "{crafted} verified");
            assert_eq!(detail, expected, "{crafted}");
        }
    }

    #[test]
    fn dispatch_reaches_the_table_for_a_migrated_provider() {
        let mut fake = Fake::new(|request: &ProbeRequest| {
            if header(request, "Authorization") == "Bearer live-openrouter" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let verdicts = verify_all(
            &[Candidate {
                type_name: "openrouter_api_key".to_string(),
                value: "live-openrouter".to_string(),
                ..Default::default()
            }],
            &mut fake,
            &mut RefusingDialer,
        );
        assert_eq!(verdicts.len(), 1);
        assert!(verdicts[0].verified, "{:?}", verdicts[0]);
        assert_eq!(fake.requests[0].url, OPENROUTER_KEY_URL);
    }

    #[test]
    fn slack_needs_ok_true_in_the_body() {
        let mut fake = Fake::new(|_request: &ProbeRequest| {
            Some(ProbeResponse {
                status: 200,
                body: br#"{"ok":true}"#.to_vec(),
            })
        });
        let candidate = Candidate {
            type_name: "slack_token".to_string(),
            value: "xoxb-live".to_string(),
            ..Default::default()
        };
        let (verified, _) = check(&candidate, &mut fake, &mut RefusingDialer);
        assert!(verified);
        assert_eq!(fake.requests[0].method, "POST");
        assert_eq!(
            header(&fake.requests[0], "Authorization"),
            "Bearer xoxb-live"
        );

        let mut dead = Fake::new(|_request: &ProbeRequest| {
            Some(ProbeResponse {
                status: 200,
                body: br#"{"ok":false}"#.to_vec(),
            })
        });
        let (verified, detail) = check(&candidate, &mut dead, &mut RefusingDialer);
        assert!(!verified);
        assert_eq!(detail, "http 200", "a 200 with ok:false is not verified");
    }

    #[test]
    fn stripe_uses_basic_auth_with_an_empty_password() {
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));
        let candidate = Candidate {
            type_name: "stripe_secret_key".to_string(),
            value: "sk_live".to_string(),
            ..Default::default()
        };
        let (verified, _) = check(&candidate, &mut fake, &mut RefusingDialer);
        assert!(verified);
        assert_eq!(
            header(&fake.requests[0], "Authorization"),
            format!("Basic {}", basic_auth("sk_live", ""))
        );
    }

    #[test]
    fn google_maps_status_decides() {
        for (status, expected, verified) in [
            ("OK", "maps status OK", true),
            ("ZERO_RESULTS", "maps status ZERO_RESULTS", true),
            (
                "REQUEST_DENIED",
                "request_denied (restricted or dead)",
                false,
            ),
            ("OVER_QUERY_LIMIT", "inconclusive (OVER_QUERY_LIMIT)", false),
        ] {
            let body = format!(r#"{{"status":"{status}"}}"#).into_bytes();
            let mut fake = Fake::new(move |_request: &ProbeRequest| {
                Some(ProbeResponse {
                    status: 200,
                    body: body.clone(),
                })
            });
            let candidate = Candidate {
                type_name: "google_api_key".to_string(),
                value: "AIza-live".to_string(),
                ..Default::default()
            };
            let (got, detail) = check(&candidate, &mut fake, &mut RefusingDialer);
            assert_eq!(got, verified, "{status}");
            assert_eq!(detail, expected, "{status}");
        }
    }

    #[test]
    fn twilio_puts_the_key_in_the_path_and_basic_auth() {
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));
        let candidate = Candidate {
            type_name: "twilio_api_key".to_string(),
            value: "SK123".to_string(),
            ..Default::default()
        };
        let (verified, _) = check(&candidate, &mut fake, &mut RefusingDialer);
        assert!(verified);
        assert_eq!(
            fake.requests[0].url,
            "https://api.twilio.com/2010-04-01/Accounts/SK123.json"
        );
        assert_eq!(
            header(&fake.requests[0], "Authorization"),
            format!("Basic {}", basic_auth("SK123", ""))
        );
    }

    #[test]
    fn shopify_refuses_to_guess_the_shop() {
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));
        let candidate = Candidate {
            type_name: "shopify_access_token".to_string(),
            value: "shpat".to_string(),
            ..Default::default()
        };
        let (verified, detail) = check(&candidate, &mut fake, &mut RefusingDialer);
        assert!(!verified);
        assert!(detail.contains("shop hostname required"));
        assert!(fake.requests.is_empty());

        let candidate = Candidate {
            secret: "shop.myshopify.com".to_string(),
            ..candidate
        };
        let (verified, _) = check(&candidate, &mut fake, &mut RefusingDialer);
        assert!(verified);
        assert_eq!(
            fake.requests[0].url,
            "https://shop.myshopify.com/admin/api/2024-01/shop.json"
        );
        assert_eq!(header(&fake.requests[0], "X-Shopify-Access-Token"), "shpat");
    }

    fn jwt(payload: &str) -> String {
        format!(
            "h.{}.s",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
        )
    }

    #[test]
    fn supabase_takes_the_ref_from_the_token_and_refuses_a_crafted_one() {
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));
        let candidate = Candidate {
            type_name: "supabase_service_role_jwt".to_string(),
            value: jwt(r#"{"ref":"abcdefghij"}"#),
            ..Default::default()
        };
        let (verified, _) = check(&candidate, &mut fake, &mut RefusingDialer);
        assert!(verified);
        assert_eq!(
            fake.requests[0].url,
            "https://abcdefghij.supabase.co/rest/v1/"
        );
        assert_eq!(header(&fake.requests[0], "apikey"), candidate.value);

        let from_issuer = Candidate {
            value: jwt(r#"{"iss":"https://zyxwvutsrq.supabase.co/auth/v1"}"#),
            ..candidate.clone()
        };
        let (verified, _) = check(&from_issuer, &mut fake, &mut RefusingDialer);
        assert!(verified);
        assert_eq!(
            fake.requests[1].url,
            "https://zyxwvutsrq.supabase.co/rest/v1/"
        );

        for crafted in [
            jwt(r#"{"ref":"abc.def.ghi"}"#),
            jwt(r#"{"ref":"ABCDEFGHIJ"}"#),
            jwt(r#"{"iss":"https://evil.test/auth/v1"}"#),
            "not-a-jwt".to_string(),
        ] {
            let (verified, detail) = check(
                &Candidate {
                    value: crafted,
                    ..candidate.clone()
                },
                &mut fake,
                &mut RefusingDialer,
            );
            assert!(!verified);
            assert_eq!(detail, "no project ref in token");
        }
    }

    struct RecordingDialer {
        seen: Vec<(String, String)>,
        accept: bool,
    }

    impl Dialer for RecordingDialer {
        fn connect(&mut self, host: &str, port: &str) -> bool {
            self.seen.push((host.to_string(), port.to_string()));
            self.accept
        }
    }

    #[test]
    fn database_url_probes_a_port_and_refuses_a_private_guess() {
        let candidate = |value: &str| Candidate {
            type_name: "database_url".to_string(),
            value: value.to_string(),
            ..Default::default()
        };
        let mut dialer = RecordingDialer {
            seen: Vec::new(),
            accept: true,
        };
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));

        let (verified, detail) = check(
            &candidate("postgres://user:pass@db.test/app"),
            &mut fake,
            &mut dialer,
        );
        assert!(verified);
        assert_eq!(detail, "tcp 5432 accepted");
        assert_eq!(
            dialer.seen.last(),
            Some(&("db.test".to_string(), "5432".to_string()))
        );

        let (verified, _) = check(
            &candidate("mysql://user:pass@db.test:3307/app"),
            &mut fake,
            &mut dialer,
        );
        assert!(verified);
        assert_eq!(
            dialer.seen.last(),
            Some(&("db.test".to_string(), "3307".to_string()))
        );

        let (verified, detail) = check(&candidate("smtp://db.test"), &mut fake, &mut dialer);
        assert!(!verified);
        assert_eq!(detail, "unknown scheme");

        let (verified, detail) = check(&candidate("not a url"), &mut fake, &mut dialer);
        assert!(!verified);
        assert_eq!(detail, "unparseable url");

        let mut refusing = RecordingDialer {
            seen: Vec::new(),
            accept: false,
        };
        let (verified, detail) = check(
            &candidate("postgres://db.test/app"),
            &mut fake,
            &mut refusing,
        );
        assert!(!verified);
        assert_eq!(detail, "connect failed");
    }

    #[test]
    fn unverifiable_types_and_duplicates_are_dropped_and_the_cap_holds() {
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));
        let mut candidates = vec![
            Candidate {
                type_name: "api_key".to_string(),
                value: "generic".to_string(),
                ..Default::default()
            },
            Candidate {
                type_name: "openrouter_api_key".to_string(),
                value: "same".to_string(),
                ..Default::default()
            },
            Candidate {
                type_name: "openrouter_api_key".to_string(),
                value: "same".to_string(),
                ..Default::default()
            },
        ];
        for index in 0..60 {
            candidates.push(Candidate {
                type_name: "openrouter_api_key".to_string(),
                value: format!("key-{index}"),
                ..Default::default()
            });
        }

        let verdicts = verify_all(&candidates, &mut fake, &mut RefusingDialer);
        assert_eq!(
            verdicts.len(),
            MAX_CHECKS,
            "unverifiable types are dropped, duplicates collapse, the cap holds"
        );
        assert!(verdicts.iter().all(|verdict| verdict.verified));
    }

    #[test]
    fn an_empty_value_is_not_probed() {
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));
        let verdicts = verify_all(
            &[Candidate {
                type_name: "github_token".to_string(),
                value: String::new(),
                ..Default::default()
            }],
            &mut fake,
            &mut RefusingDialer,
        );
        assert!(verdicts.is_empty());
        assert!(fake.requests.is_empty());
    }

    #[test]
    fn a_pinned_failure_body_is_the_only_rejection_claim() {
        let check = verifier_for("circleci_token").expect("row");
        let mut rejected = Fake::new(|_request: &ProbeRequest| {
            Some(ProbeResponse {
                status: 401,
                body: br#"{ "message" : "You must log in first." }"#.to_vec(),
            })
        });
        let (verified, detail) = run_check(check, "dead", &Context::new(), &mut rejected);
        assert!(!verified);
        assert_eq!(detail, "rejected by provider");

        let mut unknown = Fake::new(|_request: &ProbeRequest| {
            Some(ProbeResponse {
                status: 401,
                body: br#"{"message":"nope"}"#.to_vec(),
            })
        });
        let (verified, detail) = run_check(check, "odd", &Context::new(), &mut unknown);
        assert!(!verified);
        assert_eq!(detail, "inconclusive (rejected by provider)");
    }

    #[test]
    fn an_unpinned_provider_never_claims_rejection() {
        let check = verifier_for("posthog_api_key").expect("row");
        let mut context = Context::new();
        context.insert("posthog_host".to_string(), "https://ph.test".to_string());
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(401));
        let (verified, detail) = run_check(check, "key", &context, &mut fake);
        assert!(!verified);
        assert_eq!(detail, "inconclusive (failure body unpinned)");
    }

    #[test]
    fn a_firebase_database_url_probes_only_an_rtdb_host() {
        let check = verifier_for("firebase_database_url").expect("row");
        let mut fake = Fake::new(|request: &ProbeRequest| {
            assert!(
                request.url.ends_with("/.json?shallow=true"),
                "{}",
                request.url
            );
            Some(ProbeResponse {
                status: 200,
                body: br#"{"users":true}"#.to_vec(),
            })
        });
        let (verified, detail) = run_check(
            check,
            "https://acme-default-rtdb.firebaseio.com",
            &Context::new(),
            &mut fake,
        );
        assert!(verified, "{detail}");
        assert_eq!(fake.requests.len(), 1);
        assert_eq!(fake.requests[0].method, "GET");

        let mut crafted = Fake::new(|_request: &ProbeRequest| ok(200));
        let (verified, detail) = run_check(
            check,
            "https://acme.firebaseio.com.evil.test",
            &Context::new(),
            &mut crafted,
        );
        assert!(!verified);
        assert_eq!(detail, "no endpoint");
        assert!(
            crafted.requests.is_empty(),
            "a crafted host is never dialed"
        );
    }

    #[test]
    fn a_restricted_body_means_live_but_scoped() {
        let check = verifier_for("resend_token").expect("row");
        let mut fake = Fake::new(|_request: &ProbeRequest| {
            Some(ProbeResponse {
                status: 403,
                body: br#"{"name":"restricted_api_key"}"#.to_vec(),
            })
        });
        let (verified, detail) = run_check(check, "re_live", &Context::new(), &mut fake);
        assert!(verified);
        assert_eq!(detail, "live but scope-restricted");
    }

    #[test]
    fn a_discord_webhook_outside_discords_hosts_is_not_fetched() {
        let check = verifier_for("discord_webhook_url").expect("row");
        let mut fake = Fake::new(|_request: &ProbeRequest| ok(200));

        let (verified, detail) = run_check(
            check,
            "https://evil.test/api/webhooks/1/x",
            &Context::new(),
            &mut fake,
        );
        assert!(!verified);
        assert_eq!(detail, "host not allowed");
        assert!(fake.requests.is_empty());

        let (verified, _) = run_check(
            check,
            "https://discord.com/api/webhooks/1/x",
            &Context::new(),
            &mut fake,
        );
        assert!(verified);
        assert_eq!(fake.requests[0].url, "https://discord.com/api/webhooks/1/x");
    }

    #[test]
    fn telegram_requires_ok_true() {
        let check = verifier_for("telegram_bot_token").expect("row");
        let mut live = Fake::new(|request: &ProbeRequest| {
            assert_eq!(request.url, "https://api.telegram.org/bot123:abc/getMe");
            Some(ProbeResponse {
                status: 200,
                body: br#"{"ok":true,"result":{"id":1}}"#.to_vec(),
            })
        });
        let (verified, _) = run_check(check, "123:abc", &Context::new(), &mut live);
        assert!(verified);

        let mut dead = Fake::new(|_request: &ProbeRequest| {
            Some(ProbeResponse {
                status: 401,
                body: br#"{"ok":false}"#.to_vec(),
            })
        });
        let (verified, detail) = run_check(check, "123:dead", &Context::new(), &mut dead);
        assert!(!verified);
        assert_eq!(detail, "rejected by provider");
    }
}
