//! The opt-in active verification stage.
//!
//! Which stored secrets may be probed, what context a probe needs, and how the verdict
//! is written back. The rules themselves — the table, the failure discriminators, the
//! verdict text — live in `jsscan-secrets::verify`; this module is the part that knows
//! about rows and the database.
//!
//! Three behaviours are load-bearing and each has its own test:
//!
//! - **A masked value is never probed.** `sk-****abcd` cannot succeed, so a probe would
//!   only manufacture a "rejected" verdict for a value that was never really there.
//! - **An AWS access key id is probed only with its paired secret**, matched on the
//!   source they were both found in, falling back to the scan's single secret key.
//! - **A context the value does not encode is derived from the row**, and a check that
//!   needs one it cannot find reports `context missing` without a request. That is what
//!   keeps a live Algolia key from being called dead because its app id was two fields
//!   away.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use jsscan_core::model::SecretRow;
use jsscan_secrets::verify::{
    self, Candidate, Context, Dialer, ProbeRequest, ProbeResponse, Transport,
};
use jsscan_store::Store;
use regex::Regex;

use crate::anyhow_like::Result;

/// Run the pass over one scan's stored secrets and record every verdict.
///
/// Returns how many verdicts were written. A scan with nothing verifiable is not an
/// error: most scans are exactly that.
pub fn verify_scan_secrets(
    store: &Store,
    scan_id: &str,
    transport: &mut dyn Transport,
    dialer: &mut dyn Dialer,
) -> Result<usize> {
    let rows = jsscan_store::load_secrets(store, scan_id).map_err(|error| error.to_string())?;

    // AWS needs the pair: an access key id names an account and cannot be signed alone.
    // Pairs are matched on the source they were both found in, falling back to the scan's
    // single secret key when exactly one exists.
    let mut pairs: HashMap<String, String> = HashMap::new();
    let mut singles: Vec<String> = Vec::new();
    for row in &rows {
        if row.r#type != "aws_secret_access_key" || row.value.is_empty() || looks_masked(&row.value)
        {
            continue;
        }
        if !row.source_url.is_empty() {
            pairs
                .entry(row.source_url.clone())
                .or_insert_with(|| row.value.clone());
        }
        singles.push(row.value.clone());
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    for row in &rows {
        if !verify::is_verifiable(&row.r#type) || row.value.is_empty() || looks_masked(&row.value) {
            continue;
        }
        if !seen.insert(format!("{}\u{0}{}", row.r#type, row.value)) {
            continue;
        }

        let mut candidate = Candidate {
            type_name: row.r#type.clone(),
            value: row.value.clone(),
            ..Default::default()
        };
        if row.r#type == "aws_access_key_id" {
            candidate.secret = pairs.get(&row.source_url).cloned().unwrap_or_default();
            if candidate.secret.is_empty() && singles.len() == 1 {
                candidate.secret = singles[0].clone();
            }
        }
        let context = secret_verify_context(row);
        if !context.is_empty() {
            // Shopify's verifier has always taken the shop host in `Candidate.Secret`;
            // the context facet now supplies it from the row's own source URL.
            if row.r#type == "shopify_access_token" && candidate.secret.is_empty() {
                candidate.secret = context.get("shop").cloned().unwrap_or_default();
            }
            candidate.context = context;
        }
        candidates.push(candidate);
    }

    if candidates.is_empty() {
        return Ok(0);
    }

    let mut written = 0;
    for verdict in verify::verify_all(&candidates, transport, dialer) {
        jsscan_store::write::set_secret_verdict(
            store,
            scan_id,
            &verdict.type_name,
            &verdict.value,
            verdict.verified,
            &verdict.detail,
        )
        .map_err(|error| error.to_string())?;
        written += 1;
    }
    Ok(written)
}

/// Read the stored `verify_secrets` switch and run the pass when it is on.
///
/// The switch is read back from the store rather than taken from the launch options: the
/// URI page may flip it while the scan is still running, and the toggle wins. Factored
/// out of the scan loop so the gate itself is testable without a provider.
pub fn verify_if_requested(
    store: &Store,
    scan_id: &str,
    transport: &mut dyn Transport,
    dialer: &mut dyn Dialer,
) -> Result<usize> {
    let requested = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| scan.options.verify_secrets)
        .unwrap_or(false);
    if !requested {
        return Ok(0);
    }
    verify_scan_secrets(store, scan_id, transport, dialer)
}

/// Run the pass with the real HTTP transport and the guarded dialler.
///
/// This is what the on-demand route uses. It deliberately ignores the stored switch: the
/// button exists to run the checks now, while the switch decides whether a crawl runs them
/// afterwards — the same split Go's `handleVerifySecrets` keeps from `verifySecretsIfAsked`.
pub fn verify_scan_live(store: &Store, scan_id: &str) -> Result<usize> {
    verify_scan_secrets(
        store,
        scan_id,
        &mut jsscan_crawl::probe::Prober::new(),
        &mut GuardDialer,
    )
}

/// The TCP seam for `database_url`, through the SSRF guard.
pub struct GuardDialer;

impl Dialer for GuardDialer {
    fn connect(&mut self, host: &str, port: &str) -> bool {
        let Ok(port) = port.parse::<u16>() else {
            return false;
        };
        jsscan_net::netguard::dial(host, port).is_ok()
    }
}

/// A transport that can only answer with a canned response, for tests and dry runs.
pub struct Scripted {
    responses: Vec<ProbeResponse>,
    requests: Vec<ProbeRequest>,
}

impl Scripted {
    pub fn new(responses: Vec<ProbeResponse>) -> Self {
        Self {
            responses,
            requests: Vec::new(),
        }
    }

    pub fn requests(&self) -> &[ProbeRequest] {
        &self.requests
    }
}

impl Transport for Scripted {
    fn send(&mut self, request: &ProbeRequest) -> Option<ProbeResponse> {
        self.requests.push(request.clone());
        if self.responses.is_empty() {
            None
        } else {
            Some(self.responses.remove(0))
        }
    }
}

/// The context keys a verifier needs but the value does not encode.
///
/// `token_meta_json` is the primary seam (offline claims such as the AWS account id);
/// co-location adds what the row's own source line or URL names.
fn secret_verify_context(row: &SecretRow) -> Context {
    let mut context = Context::new();
    if !row.token_meta_json.is_empty() && row.token_meta_json != "{}" {
        if let Ok(serde_json::Value::Object(meta)) =
            serde_json::from_str::<serde_json::Value>(&row.token_meta_json)
        {
            for (key, value) in meta {
                if let Some(text) = value
                    .as_str()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                {
                    context.insert(key, text.to_string());
                }
            }
        }
    }
    // token_meta names the Algolia application id after its own detector; the check's
    // facet key is the generic app_id.
    if !context.contains_key("app_id") {
        if let Some(value) = context.get("algolia_app_id").cloned() {
            context.insert("app_id".to_string(), value);
        }
    }
    if row.r#type == "algolia_admin_key" && !context.contains_key("app_id") {
        if let Some(captures) = algolia_app_id_re().captures(&row.context) {
            if let Some(app) = captures.get(1) {
                context.insert("app_id".to_string(), app.as_str().to_string());
            }
        }
    }
    if row.r#type == "posthog_api_key" {
        let haystack = format!("{} {}", row.context, row.source_url);
        if let Some(captures) = posthog_host_re().captures(&haystack) {
            if let Some(region) = captures.get(1) {
                context.insert(
                    "posthog_host".to_string(),
                    format!("https://{}.posthog.com", region.as_str().to_lowercase()),
                );
            }
        }
    }
    if row.r#type == "grafana_service_account_token" && !context.contains_key("grafana_host") {
        let haystack = format!("{} {}", row.context, row.source_url);
        if let Some(captures) = grafana_host_re().captures(&haystack) {
            let scheme = captures
                .get(1)
                .map(|value| value.as_str().to_lowercase())
                .unwrap_or_default();
            let host = captures
                .get(2)
                .map(|value| value.as_str().to_lowercase())
                .unwrap_or_default();
            // A bare link to the vendor's own site is not a stack.
            if host != "grafana.com" && host != "www.grafana.com" {
                context.insert("grafana_host".to_string(), format!("{scheme}://{host}"));
            }
        }
    }
    if row.r#type == "okta_api_token" && !context.contains_key("okta_domain") {
        let haystack = format!("{} {}", row.context, row.source_url);
        if let Some(captures) = okta_host_re().captures(&haystack) {
            if let Some(subdomain) = captures.get(1) {
                let host = format!("{}.okta.com", subdomain.as_str().to_lowercase());
                match host.as_str() {
                    "developer.okta.com" | "www.okta.com" | "support.okta.com"
                    | "help.okta.com" | "docs.okta.com" => {}
                    _ => {
                        context.insert("okta_domain".to_string(), format!("https://{host}"));
                    }
                }
            }
        }
    }
    if row.r#type == "shopify_access_token" {
        if let Ok(parsed) = url::Url::parse(&row.source_url) {
            let host = parsed.host_str().unwrap_or_default().to_lowercase();
            if host.ends_with(".myshopify.com") {
                context.insert("shop".to_string(), host);
            }
        }
    }
    if row.r#type == "auth0_client_secret" {
        let haystack = format!("{} {}", row.context, row.source_url);
        if !context.contains_key("auth0_domain") {
            if let Some(captures) = auth0_tenant_re().captures(&haystack) {
                if let Some(tenant) = captures.get(1) {
                    context.insert(
                        "auth0_domain".to_string(),
                        format!("https://{}", tenant.as_str().to_lowercase()),
                    );
                }
            }
        }
        if !context.contains_key("auth0_client_id") {
            if let Some(captures) = auth0_client_id_re().captures(&haystack) {
                if let Some(id) = captures.get(1) {
                    context.insert("auth0_client_id".to_string(), id.as_str().to_string());
                }
            }
        }
    }
    if row.r#type == "dockerhub_access_token" && !context.contains_key("dockerhub_username") {
        let haystack = format!("{} {}", row.context, row.source_url);
        let username = dockerhub_user_re()
            .captures(&haystack)
            .and_then(|captures| captures.get(1).map(|user| user.as_str().to_string()))
            .or_else(|| {
                dockerhub_user_field_re()
                    .captures(&haystack)
                    .and_then(|captures| captures.get(1).map(|user| user.as_str().to_string()))
            });
        if let Some(username) = username {
            context.insert("dockerhub_username".to_string(), username.to_lowercase());
        }
    }
    if row.r#type == "firebase_web_api_key" && !context.contains_key("firebase_project") {
        let haystack = format!("{} {}", row.context, row.source_url);
        let project = firebase_project_field_re()
            .captures(&haystack)
            .and_then(|captures| captures.get(1).map(|m| m.as_str().to_lowercase()))
            .or_else(|| {
                firebase_host_re()
                    .captures(&haystack)
                    .and_then(|captures| captures.get(1).map(|m| m.as_str().to_lowercase()))
            })
            .or_else(|| {
                let aud = jsscan_secrets::verify::jwt_claim_string(&row.value, "aud");
                if aud.is_empty() {
                    None
                } else {
                    Some(aud.to_lowercase())
                }
            });
        if let Some(project) = project {
            context.insert("firebase_project".to_string(), project);
        }
    }
    context
}

/// Has this value been masked before storage? Such a value can never be verified.
fn looks_masked(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes.iter().all(|byte| *byte == b'*') {
        return true;
    }
    if bytes.len() <= 8 {
        return false;
    }
    bytes[4..bytes.len() - 4].iter().all(|byte| *byte == b'*')
}

fn algolia_app_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:app[_-]?id|application[_-]?id)["']?\s*[:=]\s*["']([A-Z0-9]{8,12})["']"#,
        )
        .expect("algolia app id regex")
    })
}

fn posthog_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)https://(us|eu)(?:\.i)?\.posthog\.com").expect("posthog"))
}

fn grafana_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(https?)://([a-z0-9.-]*grafana[a-z0-9.-]*)").expect("grafana")
    })
}

fn okta_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)https://([a-z0-9-]+)\.okta\.com").expect("okta"))
}

/// Finds the tenant domain the bundle names; the verifier pins the dialed host
/// to *.auth0.com itself, so a lookalike domain extracted here is refused
/// rather than probed.
fn auth0_tenant_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:https://)?([a-z0-9][a-z0-9-]{0,60}\.auth0\.com)").expect("auth0 tenant")
    })
}

/// Finds the client id paired with an Auth0 client secret. Auth0 client ids
/// are 32 hex characters; anything looser would pair the secret with an
/// unrelated identifier.
fn auth0_client_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)client[_-]?id["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?"#)
            .expect("auth0 client id")
    })
}

/// Finds the Docker Hub username the PAT belongs to, either from a
/// hub.docker.com/u/<name> profile link or a username field near a docker
/// mention. The PAT itself does not encode it.
fn dockerhub_user_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)hub\.docker\.com/u/([a-z0-9][a-z0-9_.-]{2,34})").expect("dockerhub user")
    })
}

fn dockerhub_user_field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:dockerhub|docker[_-]?hub|hub\.docker\.com)[^\n]{0,100}?(?:user(?:name)?|login)["']?\s*[:=]\s*["']?([a-z0-9][a-z0-9_.-]{2,34})"#,
        )
        .expect("dockerhub user field")
    })
}

/// Finds the project id a Firebase web config names beside its API key.
fn firebase_project_field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)project[_-]?id["']?\s*[:=]\s*["']([a-z][a-z0-9-]{2,29})["']"#)
            .expect("firebase project field")
    })
}

/// Finds the Firebase project in a *.firebaseapp.com / *.web.app /
/// *.firebaseio.com / *.appspot.com host — the referrer the key was issued for.
fn firebase_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:https?://)?([a-z][a-z0-9-]{2,29})\.(?:firebaseapp\.com|web\.app|firebaseio\.com|firebasedatabase\.app|appspot\.com)",
        )
        .expect("firebase host")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;

    fn temp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("jsscan-verify-{tag}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let options: Options =
            serde_json::from_value(serde_json::json!({ "domain": "a.test" })).expect("options");
        store.create_scan("s1", &options).expect("scan");
        (store, path)
    }

    fn seed_secret(
        store: &Store,
        secret_type: &str,
        value: &str,
        source_url: &str,
        severity: &str,
    ) {
        store
            .db()
            .execute(
                "INSERT INTO scan_secrets
                   (scan_id, type, value, source_url, severity, description, policy_status,
                    occurrences)
                 VALUES ('s1', ?1, ?2, ?3, ?4, 'd', 'UNCLASSIFIED', 1)",
                (secret_type, value, source_url, severity),
            )
            .expect("secret");
    }

    fn reply(status: u16, body: &[u8]) -> ProbeResponse {
        ProbeResponse {
            status,
            body: body.to_vec(),
        }
    }

    fn row(store: &Store, secret_type: &str) -> SecretRow {
        jsscan_store::load_secrets(store, "s1")
            .expect("rows")
            .into_iter()
            .find(|row| row.r#type == secret_type)
            .expect("row")
    }

    #[test]
    fn a_live_key_is_recorded_verified_and_promoted() {
        let (store, path) = temp_store("live");
        seed_secret(
            &store,
            "openai_api_key",
            "sk-live",
            "https://a.test/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(200, b"")]);

        let written =
            verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        assert_eq!(written, 1);
        assert_eq!(transport.requests().len(), 1);
        assert_eq!(
            transport.requests()[0].url,
            "https://api.openai.com/v1/models"
        );
        let stored = row(&store, "openai_api_key");
        assert_eq!(stored.verified, Some(true));
        assert_eq!(stored.verify_detail, "http 200");
        assert_eq!(
            stored.severity, "critical",
            "a live key is promoted: this is the one to revoke first"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_pinned_rejection_is_recorded_but_the_severity_stays() {
        let (store, path) = temp_store("rejected");
        seed_secret(
            &store,
            "contentful_personal_access_token",
            "CFPAT-dead",
            "https://a.test/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(
            401,
            br#"{"message":"An access token is required.","sys":{"id":"AccessTokenInvalid","type":"Error"}}"#,
        )]);

        verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        let stored = row(&store, "contentful_personal_access_token");
        assert_eq!(stored.verified, Some(false));
        assert_eq!(stored.verify_detail, "rejected by provider");
        assert_eq!(
            stored.severity, "high",
            "the JS still leaked the string; the provider just refused it"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unpinned_401_is_inconclusive_not_dead() {
        let (store, path) = temp_store("unpinned");
        seed_secret(
            &store,
            "deepseek_api_key",
            "sk-deepseek",
            "https://a.test/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(401, b"unauthorized")]);

        verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        let stored = row(&store, "deepseek_api_key");
        assert_eq!(stored.verified, Some(false));
        assert_eq!(stored.verify_detail, "inconclusive (failure body unpinned)");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_masked_value_is_never_probed() {
        let (store, path) = temp_store("masked");
        seed_secret(
            &store,
            "openai_api_key",
            "sk-****abcd",
            "https://a.test/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(200, b"")]);

        let written =
            verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        assert_eq!(written, 0);
        assert!(
            transport.requests().is_empty(),
            "a masked placeholder cannot be verified"
        );
        assert_eq!(row(&store, "openai_api_key").verified, None);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_aws_pair_comes_from_the_same_source() {
        let (store, path) = temp_store("aws");
        seed_secret(
            &store,
            "aws_access_key_id",
            "AKIAIOSFODNN7EXAMPLE",
            "https://a.test/config.js",
            "high",
        );
        seed_secret(
            &store,
            "aws_secret_access_key",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "https://a.test/config.js",
            "critical",
        );
        let mut transport = Scripted::new(vec![reply(
            200,
            b"<GetCallerIdentityResponse><GetCallerIdentityResult/></GetCallerIdentityResponse>",
        )]);

        verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        let request = &transport.requests()[0];
        // GET with the action as a query string: a read-only probe is a read.
        assert_eq!(request.method, "GET");
        assert_eq!(
            request.url,
            "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
        );
        assert!(
            request
                .headers
                .iter()
                .any(|(name, value)| name == "Authorization"
                    && value.contains("Credential=AKIAIOSFODNN7EXAMPLE/")),
            "the pair must be signed with the access key id: {request:?}"
        );
        assert!(
            request.body.is_empty(),
            "the GET probe carries no body: {request:?}"
        );
        assert_eq!(row(&store, "aws_access_key_id").verified, Some(true));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_shopify_token_takes_its_shop_from_the_source_url() {
        let (store, path) = temp_store("shopify");
        seed_secret(
            &store,
            "shopify_access_token",
            "shpat_live",
            "https://acme.myshopify.com/assets/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(200, b"")]);

        verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        assert_eq!(
            transport.requests()[0].url,
            "https://acme.myshopify.com/admin/api/2024-01/shop.json"
        );
        assert_eq!(row(&store, "shopify_access_token").verified, Some(true));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_context_bound_key_without_context_is_not_probed() {
        let (store, path) = temp_store("algolia");
        seed_secret(
            &store,
            "algolia_admin_key",
            "admin-key",
            "https://a.test/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(200, b"")]);

        verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        assert!(
            transport.requests().is_empty(),
            "the key names no host, so nothing can be asked"
        );
        let stored = row(&store, "algolia_admin_key");
        assert_eq!(stored.verified, Some(false));
        assert_eq!(stored.verify_detail, "context missing: app_id");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_context_the_row_names_is_used() {
        let (store, path) = temp_store("okta");
        seed_secret(
            &store,
            "okta_api_token",
            "00abc",
            "https://acme.okta.com/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(200, b"")]);

        verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        assert_eq!(
            transport.requests()[0].url,
            "https://acme.okta.com/api/v1/users/me"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unverifiable_type_is_skipped() {
        let (store, path) = temp_store("generic");
        seed_secret(
            &store,
            "api_key",
            "some-value",
            "https://a.test/app.js",
            "medium",
        );
        let mut transport = Scripted::new(vec![reply(200, b"")]);

        let written =
            verify_scan_secrets(&store, "s1", &mut transport, &mut GuardDialer).expect("verify");

        assert_eq!(written, 0);
        assert!(transport.requests().is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_stored_switch_is_what_runs_the_pass() {
        let (store, path) = temp_store("gate");
        seed_secret(
            &store,
            "openai_api_key",
            "sk-live",
            "https://a.test/app.js",
            "high",
        );
        let mut transport = Scripted::new(vec![reply(200, b"")]);

        let written =
            verify_if_requested(&store, "s1", &mut transport, &mut GuardDialer).expect("gate off");
        assert_eq!(written, 0, "a scan that did not opt in is not probed");
        assert!(transport.requests().is_empty());

        store
            .db()
            .execute(
                "UPDATE scans SET options_json='{\"verify_secrets\":true}' WHERE id='s1'",
                [],
            )
            .expect("toggle");

        let written =
            verify_if_requested(&store, "s1", &mut transport, &mut GuardDialer).expect("gate on");
        assert_eq!(written, 1);
        assert_eq!(
            transport.requests().len(),
            1,
            "the toggle is read back, not taken from the launch snapshot"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn masked_and_all_star_values_are_recognised() {
        assert!(looks_masked("********"));
        assert!(looks_masked("sk-****abcd"));
        assert!(!looks_masked("sk-live-value"));
        assert!(!looks_masked(""));
        assert!(!looks_masked("short"));
    }
}
