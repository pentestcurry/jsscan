//! The operator's session credentials: the config, the cookie jar, and the lookups.
//!
//! Ported from `internal/auth`, first layer. The config is what a scan stores in
//! `options.auth_config` so the crawl can present the operator's own identity; the cookie
//! jar is the state that keeps a form login's session alive across requests.
//!
//! **Port scope.** This is the stateful but transport-free half: config types with Go's
//! wire names, the persistent cookie jar and its matching rules, `header_pairs`,
//! `cookie_header`, CSRF resolution and JSON-path token extraction. `apply_to_client`,
//! `Login`, the 401 round-tripper and the token refresher take an HTTP client whose caps
//! the runner owns; they land with the runner rather than shipping network code with no
//! consumer.

use std::collections::BTreeMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One configured cookie.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub http_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub secure: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A stored cookie, with the origin used for matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
}

impl From<Cookie> for StoredCookie {
    fn from(cookie: Cookie) -> Self {
        Self {
            name: cookie.name,
            value: cookie.value,
            domain: cookie.domain,
            path: if cookie.path.is_empty() {
                "/".to_string()
            } else {
                cookie.path
            },
            secure: cookie.secure,
            http_only: cookie.http_only,
        }
    }
}

/// The operator's credentials for one scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<Cookie>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_login: Option<FormLoginConfig>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bearer_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_refresh: Option<TokenRefreshConfig>,
}

/// A form login: where to post, what field names, and how to find a CSRF token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormLoginConfig {
    pub url: String,
    pub username: String,
    pub password: String,
    pub username_field: String,
    pub password_field: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_fields: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub csrf_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub csrf_field: String,
    #[serde(default)]
    pub follow_redirects: bool,
    /// "form" (default, urlencoded) or "json".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre_login_url: String,
    /// A regex over the pre-login body, or a cookie name, naming a dynamic CSRF token.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub csrf_selector: String,
    /// A dot path into the JSON login response whose string value becomes the bearer token.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_json_path: String,
    #[serde(skip)]
    pub extracted_token: String,
}

/// A token refresh: where to ask, and which fields carry the result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRefreshConfig {
    pub url: String,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_secret: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_fields: BTreeMap<String, String>,
    pub access_token_field: String,
    pub expires_in_field: String,
    pub token_type_field: String,
    /// Go marshals `time.Duration` as nanoseconds; this keeps the same wire number.
    #[serde(default)]
    pub interval: i64,
}

impl TokenRefreshConfig {
    /// The refresh interval, defaulting to fifteen minutes as Go does.
    pub fn interval(&self) -> std::time::Duration {
        if self.interval <= 0 {
            std::time::Duration::from_secs(15 * 60)
        } else {
            std::time::Duration::from_nanos(self.interval as u64)
        }
    }
}

/// The cookies a run carries: configured ones plus everything a login captured.
///
/// Go wraps `net/http/cookiejar` and keeps a flat list beside it. The port keeps one store
/// and applies the same matching rules to both, which is what the flat list was for: a
/// manually configured cookie is only sent when its domain matches the request host.
#[derive(Debug, Clone, Default)]
pub struct PersistentCookieJar {
    cookies: Vec<StoredCookie>,
}

impl PersistentCookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store cookies captured from a response for `host`.
    pub fn set_cookies(&mut self, host: &str, cookies: &[StoredCookie]) {
        for cookie in cookies {
            let mut stored = cookie.clone();
            if stored.domain.is_empty() {
                stored.domain = host.to_lowercase();
            }
            self.upsert(stored);
        }
    }

    /// The cookies to send to `host` over `scheme`: same domain match, path prefix, and a
    /// Secure cookie only over https.
    pub fn cookies_for(&self, host: &str, scheme: &str, path: &str) -> Vec<&StoredCookie> {
        let host = host.to_lowercase();
        let path = if path.is_empty() { "/" } else { path };
        let secure_transport = scheme.eq_ignore_ascii_case("https");
        self.cookies
            .iter()
            .filter(|cookie| cookie_domain_match(&cookie.domain, &host))
            .filter(|cookie| path.starts_with(&cookie.path))
            .filter(|cookie| !cookie.secure || secure_transport)
            .collect()
    }

    /// Every stored cookie, in insertion order.
    pub fn all_cookies(&self) -> &[StoredCookie] {
        &self.cookies
    }

    pub fn add_cookie(&mut self, cookie: StoredCookie) {
        self.upsert(cookie);
    }

    /// Same name, domain and path replaces; anything else appends.
    fn upsert(&mut self, cookie: StoredCookie) {
        if let Some(existing) = self.cookies.iter_mut().find(|known| {
            known.name == cookie.name && known.domain == cookie.domain && known.path == cookie.path
        }) {
            *existing = cookie;
            return;
        }
        self.cookies.push(cookie);
    }

    /// Install the configured cookies, so a request-scoped client sends them.
    pub fn install(&mut self, cookies: &[Cookie]) {
        for cookie in cookies {
            self.add_cookie(cookie.clone().into());
        }
    }
}

/// Whether a cookie domain applies to a host. An empty domain matches any host (a
/// host-only cookie of unknown origin).
pub fn cookie_domain_match(domain: &str, host: &str) -> bool {
    let domain = domain.trim_start_matches('.').to_lowercase();
    if domain.is_empty() {
        return true;
    }
    host == domain || host.ends_with(&format!(".{domain}"))
}

impl AuthConfig {
    /// Configured headers, the bearer token and a flattened Cookie header, as "Key: Value"
    /// strings — the shape `nuclei -H` takes.
    pub fn header_pairs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, value) in &self.headers {
            out.push(format!("{name}: {value}"));
        }
        if !self.bearer_token.is_empty() {
            out.push(format!("Authorization: Bearer {}", self.bearer_token));
        }
        let cookie = self.cookie_header();
        if !cookie.is_empty() {
            out.push(format!("Cookie: {cookie}"));
        }
        out
    }

    /// Configured and captured cookies as one `name=value; …` value.
    pub fn cookie_header(&self) -> String {
        self.cookie_header_with(None)
    }

    /// The same, with a jar's captured cookies merged in after the configured ones. First
    /// name wins, so a configured cookie is not overwritten by a captured duplicate.
    pub fn cookie_header_with(&self, jar: Option<&PersistentCookieJar>) -> String {
        let mut parts = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut add = |name: &str, value: &str| {
            if name.is_empty() || !seen.insert(name.to_string()) {
                return;
            }
            parts.push(format!("{name}={value}"));
        };
        for cookie in &self.cookies {
            add(&cookie.name, &cookie.value);
        }
        if let Some(jar) = jar {
            for cookie in jar.all_cookies() {
                add(&cookie.name, &cookie.value);
            }
        }
        parts.join("; ")
    }
}

/// Resolve a dynamic CSRF token from a pre-login response.
///
/// Cookie matching runs first (the jar is authoritative), then the selector is tried as a
/// regex over the body, unquoting the match when the page quotes the value.
pub fn extract_csrf(jar: Option<&PersistentCookieJar>, body: &[u8], selector: &str) -> String {
    if let Some(jar) = jar {
        if let Some(cookie) = jar
            .all_cookies()
            .iter()
            .find(|cookie| cookie.name.eq_ignore_ascii_case(selector) && !cookie.value.is_empty())
        {
            return cookie.value.clone();
        }
    }

    let Ok(regex) = Regex::new(selector) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(body);
    let Some(captures) = regex.captures(&text) else {
        return String::new();
    };
    let token = captures
        .get(1)
        .filter(|group| !group.as_str().is_empty())
        .map(|group| group.as_str().to_string())
        .unwrap_or_else(|| {
            captures
                .get(0)
                .map(|m| m.as_str())
                .unwrap_or("")
                .to_string()
        });
    token.trim_matches(['"', '\'']).to_string()
}

/// Walk a decoded JSON object by dot path, e.g. `data.accessToken`.
pub fn lookup_json_path(document: &Value, path: &str) -> Option<String> {
    let mut current = document;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    match current {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_pairs_and_cookie_header() {
        let mut headers = BTreeMap::new();
        headers.insert("X-Api-Key".to_string(), "abc".to_string());
        headers.insert("Accept".to_string(), "application/json".to_string());
        let config = AuthConfig {
            cookies: vec![
                Cookie {
                    name: "sid".into(),
                    value: "s1".into(),
                    ..Cookie::default()
                },
                Cookie {
                    name: "csrftoken".into(),
                    value: "c1".into(),
                    ..Cookie::default()
                },
            ],
            headers,
            bearer_token: "tok123".into(),
            ..AuthConfig::default()
        };

        let cookie_header = config.cookie_header();
        assert!(cookie_header.contains("sid=s1"), "{cookie_header}");
        assert!(cookie_header.contains("csrftoken=c1"), "{cookie_header}");

        let joined = config.header_pairs().join("|");
        for want in ["X-Api-Key: abc", "Authorization: Bearer tok123", "Cookie: "] {
            assert!(joined.contains(want), "missing {want}: {joined}");
        }
    }

    #[test]
    fn the_cookie_jar_upserts_instead_of_duplicating() {
        let mut jar = PersistentCookieJar::new();
        jar.add_cookie(StoredCookie {
            name: "session".into(),
            value: "abc".into(),
            path: "/".into(),
            ..StoredCookie::default()
        });
        assert_eq!(jar.all_cookies().len(), 1);
        assert_eq!(jar.all_cookies()[0].value, "abc");

        jar.add_cookie(StoredCookie {
            name: "session".into(),
            value: "xyz".into(),
            path: "/".into(),
            ..StoredCookie::default()
        });
        assert_eq!(jar.all_cookies().len(), 1, "upsert, not append");
        assert_eq!(jar.all_cookies()[0].value, "xyz");
    }

    #[test]
    fn captured_cookies_come_back_for_their_host() {
        let mut jar = PersistentCookieJar::new();
        jar.set_cookies(
            "example.com",
            &[
                StoredCookie {
                    name: "a".into(),
                    value: "1".into(),
                    ..StoredCookie::default()
                },
                StoredCookie {
                    name: "b".into(),
                    value: "2".into(),
                    ..StoredCookie::default()
                },
            ],
        );
        let cookies = jar.cookies_for("example.com", "https", "/");
        assert_eq!(cookies.len(), 2);
        assert!(jar
            .cookies_for("other.example", "https", "/")
            .iter()
            .all(|cookie| cookie.domain.is_empty()));
    }

    #[test]
    fn a_configured_cookie_is_only_sent_to_a_matching_host() {
        let mut jar = PersistentCookieJar::new();
        jar.install(&[Cookie {
            name: "sid".into(),
            value: "v".into(),
            domain: "example.com".into(),
            ..Cookie::default()
        }]);

        assert_eq!(jar.cookies_for("example.com", "https", "/").len(), 1);
        assert_eq!(jar.cookies_for("api.example.com", "https", "/").len(), 1);
        assert!(jar.cookies_for("elsewhere.test", "https", "/").is_empty());
    }

    #[test]
    fn a_secure_cookie_is_not_sent_over_plain_http() {
        let mut jar = PersistentCookieJar::new();
        jar.add_cookie(StoredCookie {
            name: "sid".into(),
            value: "v".into(),
            domain: "example.com".into(),
            path: "/".into(),
            secure: true,
            http_only: true,
        });
        assert_eq!(jar.cookies_for("example.com", "https", "/").len(), 1);
        assert!(jar.cookies_for("example.com", "http", "/").is_empty());
    }

    #[test]
    fn without_a_jar_the_header_is_the_configured_cookies() {
        let config = AuthConfig {
            cookies: vec![Cookie {
                name: "sid".into(),
                value: "s1".into(),
                ..Cookie::default()
            }],
            ..AuthConfig::default()
        };
        assert_eq!(config.cookie_header(), "sid=s1");
        assert_eq!(AuthConfig::default().cookie_header(), "");
    }

    #[test]
    fn csrf_resolves_from_the_jar_before_the_body() {
        let mut jar = PersistentCookieJar::new();
        jar.add_cookie(StoredCookie {
            name: "csrf".into(),
            value: "dyn-token".into(),
            ..StoredCookie::default()
        });
        let body = br#"<meta name="csrf-token" content="body-token">"#;

        assert_eq!(extract_csrf(Some(&jar), body, "csrf"), "dyn-token");
        assert_eq!(
            extract_csrf(None, body, r#"content="([^"]+)""#),
            "body-token"
        );
    }

    #[test]
    fn csrf_regex_unquotes_its_match() {
        let body = br#"<input name="_csrf" value="abc-123"></form>"#;
        assert_eq!(
            extract_csrf(None, body, r#"name="_csrf" value="([^"]+)""#),
            "abc-123"
        );
        assert_eq!(
            extract_csrf(None, body, r#"name="other" value="([^"]+)""#),
            ""
        );
        assert_eq!(
            extract_csrf(None, br#"data-token='quoted'"#, r"data-token='([^']+)'"),
            "quoted"
        );
    }

    #[test]
    fn json_paths_walk_objects_only() {
        let document: Value = serde_json::json!({"data": {"accessToken": "x", "n": 5}});
        assert_eq!(
            lookup_json_path(&document, "data.accessToken").as_deref(),
            Some("x")
        );
        assert_eq!(lookup_json_path(&document, "data.missing"), None);
        assert_eq!(lookup_json_path(&document, "data.accessToken.deep"), None);
        assert_eq!(
            lookup_json_path(&document, "data.n"),
            None,
            "numbers are not tokens"
        );
    }

    #[test]
    fn the_refresh_interval_defaults_to_fifteen_minutes() {
        let config = TokenRefreshConfig {
            url: "http://127.0.0.1:1".into(),
            refresh_token: "r".into(),
            access_token_field: "access_token".into(),
            ..TokenRefreshConfig::default()
        };
        assert_eq!(config.interval(), std::time::Duration::from_secs(15 * 60));

        let explicit = TokenRefreshConfig {
            interval: 5_000_000_000,
            ..config
        };
        assert_eq!(explicit.interval(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn the_wire_shape_matches_go() {
        let config: AuthConfig = serde_json::from_value(serde_json::json!({
            "cookies": [{"name": "sid", "value": "s1", "secure": true}],
            "headers": {"X-Api-Key": "abc"},
            "bearer_token": "tok",
        }))
        .expect("config");
        let value = serde_json::to_value(&config).expect("json");
        assert_eq!(value["cookies"][0]["name"], "sid");
        assert_eq!(value["cookies"][0]["secure"], true);
        assert!(value["cookies"][0].get("http_only").is_none(), "omitempty");
        assert_eq!(value["headers"]["X-Api-Key"], "abc");
        assert_eq!(value["bearer_token"], "tok");
    }
}
