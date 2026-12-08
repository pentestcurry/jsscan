//! The operator's session credentials: the config, the cookie jar, and the lookups.
//!
//! Ported from `internal/auth`, first layer. The config is what a scan stores in
//! `options.auth_config` so the crawl can present the operator's own identity; the cookie
//! jar is the state that keeps a form login's session alive across requests.
//!
//! The transport is injected: `Transport` is the one method the login and refresh
//! stages need, so the runner supplies its capped, guarded client and the tests
//! supply a table. Nothing here depends on a particular HTTP stack.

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
    /// Unix seconds after which the cookie must not be sent. `None` is a
    /// session cookie (or one whose expiry could not be read).
    pub expires_at: Option<i64>,
}

impl StoredCookie {
    /// Whether `now` (unix seconds) is at or past the cookie's expiry.
    pub fn is_expired(&self, now: i64) -> bool {
        matches!(self.expires_at, Some(at) if at <= now)
    }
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
            expires_at: parse_cookie_expiry(&cookie.expires),
        }
    }
}

/// A cookie expiry as unix seconds: an integer string or an RFC 1123 date.
fn parse_cookie_expiry(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(seconds) = raw.parse::<i64>() {
        return Some(seconds);
    }
    parse_cookie_date(raw)
}

/// `Wed, 21 Oct 2015 07:28:00 GMT` → unix seconds. Other historical HTTP date
/// shapes are ignored (the cookie is then treated as a session cookie).
fn parse_cookie_date(raw: &str) -> Option<i64> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    let offset = usize::from(parts.first().is_some_and(|part| part.ends_with(',')));
    let day: i64 = parts.get(offset)?.parse().ok()?;
    let month = month_number(parts.get(offset + 1)?)?;
    let year: i64 = parts.get(offset + 2)?.parse().ok()?;
    let clock: Vec<&str> = parts.get(offset + 3)?.split(':').collect();
    let hour: i64 = clock.first()?.parse().ok()?;
    let minute: i64 = clock.get(1)?.parse().ok()?;
    let second: i64 = clock.get(2)?.parse().ok()?;
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn month_number(name: &str) -> Option<i64> {
    let index = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|month| name.to_ascii_lowercase().starts_with(month))?;
    Some(index as i64 + 1)
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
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
        let now = unix_now();
        self.cookies
            .iter()
            .filter(|cookie| !cookie.is_expired(now))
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

// ── the transport-backed half ────────────────────────────────────────────────────

/// The user agent both Go's login and refresh send.
pub const LOGIN_USER_AGENT: &str = "jsscan/1.0 (authorized security assessment)";
/// How much of a login response is read, as in Go.
pub const LOGIN_BODY_CAP: usize = 512 * 1024;

/// One request the login/refresh stages send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// One response, with the headers the cookie and redirect rules read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The one method these stages need from an HTTP client.
pub trait Transport {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, String>;
}

impl FormLoginConfig {
    /// Perform the pre-login and the login, filling the jar and extracting a token.
    ///
    /// A non-2xx login is not an error, as in Go: the failed login is visible in the
    /// jar being empty, and the caller decides what that means.
    pub fn execute<T: Transport + ?Sized>(
        &mut self,
        transport: &mut T,
        jar: &mut PersistentCookieJar,
    ) -> Result<(), String> {
        let mut dynamic_csrf = String::new();

        if !self.pre_login_url.is_empty() {
            let mut headers = vec![("User-Agent".to_string(), LOGIN_USER_AGENT.to_string())];
            if let Some(cookie) = cookie_header_for(jar, &self.pre_login_url) {
                headers.push(("Cookie".to_string(), cookie));
            }
            if let Ok(response) = transport.send(&HttpRequest {
                method: "GET".to_string(),
                url: self.pre_login_url.clone(),
                headers,
                body: Vec::new(),
            }) {
                store_response_cookies(jar, &self.pre_login_url, &response.headers);
                if !self.csrf_selector.is_empty() {
                    dynamic_csrf = extract_csrf(Some(jar), &response.body, &self.csrf_selector);
                }
            }
        }

        let csrf = if dynamic_csrf.is_empty() {
            self.csrf_token.clone()
        } else {
            dynamic_csrf
        };

        let (body, content_type) = if self.content_type == "json" {
            let mut fields: BTreeMap<String, String> = BTreeMap::new();
            fields.insert(self.username_field.clone(), self.username.clone());
            fields.insert(self.password_field.clone(), self.password.clone());
            fields.extend(self.extra_fields.clone());
            if !csrf.is_empty() && !self.csrf_field.is_empty() {
                fields.insert(self.csrf_field.clone(), csrf);
            }
            (
                serde_json::to_vec(&fields).map_err(|error| format!("login payload: {error}"))?,
                "application/json",
            )
        } else {
            let mut fields: BTreeMap<String, String> = BTreeMap::new();
            fields.insert(self.username_field.clone(), self.username.clone());
            fields.insert(self.password_field.clone(), self.password.clone());
            fields.extend(self.extra_fields.clone());
            if !csrf.is_empty() && !self.csrf_field.is_empty() {
                fields.insert(self.csrf_field.clone(), csrf);
            }
            (
                form_encode(&fields).into_bytes(),
                "application/x-www-form-urlencoded",
            )
        };

        let mut headers = vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("User-Agent".to_string(), LOGIN_USER_AGENT.to_string()),
        ];
        if let Some(cookie) = cookie_header_for(jar, &self.url) {
            headers.push(("Cookie".to_string(), cookie));
        }

        let response = transport.send(&HttpRequest {
            method: "POST".to_string(),
            url: self.url.clone(),
            headers,
            body,
        })?;
        store_response_cookies(jar, &self.url, &response.headers);

        if response.status >= 400 {
            return Ok(());
        }

        if !self.token_json_path.is_empty() {
            if let Ok(Value::Object(document)) = serde_json::from_slice::<Value>(&response.body) {
                if let Some(token) =
                    lookup_json_path(&Value::Object(document), &self.token_json_path)
                {
                    self.extracted_token = token;
                }
            }
        }

        if self.follow_redirects {
            let mut current = self.url.clone();
            let mut status = response.status;
            let mut next_location = header(&response.headers, "location").map(str::to_string);
            for _ in 0..10 {
                if !(300..400).contains(&status) {
                    break;
                }
                let Some(location) = next_location.as_deref() else {
                    break;
                };
                let Ok(next) = resolve_location(&current, location) else {
                    break;
                };
                let mut follow_headers =
                    vec![("User-Agent".to_string(), LOGIN_USER_AGENT.to_string())];
                if let Some(cookie) = cookie_header_for(jar, &next) {
                    follow_headers.push(("Cookie".to_string(), cookie));
                }
                let followed = transport.send(&HttpRequest {
                    method: "GET".to_string(),
                    url: next.clone(),
                    headers: follow_headers,
                    body: Vec::new(),
                })?;
                store_response_cookies(jar, &next, &followed.headers);
                current = next;
                status = followed.status;
                next_location = header(&followed.headers, "location").map(str::to_string);
            }
        }

        Ok(())
    }
}

impl AuthConfig {
    /// Log in with the configured form, promoting an extracted token to the bearer.
    pub fn login<T: Transport + ?Sized>(
        &mut self,
        transport: &mut T,
        jar: &mut PersistentCookieJar,
    ) -> Result<(), String> {
        let token = {
            let Some(form) = self.form_login.as_mut() else {
                return Ok(());
            };
            form.execute(transport, jar)?;
            form.extracted_token.clone()
        };
        if !token.is_empty() {
            self.bearer_token = token;
        }
        Ok(())
    }

    /// The request headers for a scan: configured pairs, bearer, then the cookie header.
    pub fn identity_headers(&self, jar: Option<&PersistentCookieJar>) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        if !self.bearer_token.is_empty() {
            out.push((
                "Authorization".to_string(),
                format!("Bearer {}", self.bearer_token),
            ));
        }
        let cookie = self.cookie_header_with(jar);
        if !cookie.is_empty() {
            out.push(("Cookie".to_string(), cookie));
        }
        out
    }
}

impl TokenRefreshConfig {
    /// Ask the refresh endpoint and promote the returned access token.
    pub fn refresh<T: Transport + ?Sized>(
        &self,
        transport: &mut T,
        auth: &mut AuthConfig,
    ) -> Result<(), String> {
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        if !self.refresh_token.is_empty() {
            fields.insert("refresh_token".to_string(), self.refresh_token.clone());
        }
        if !self.client_id.is_empty() {
            fields.insert("client_id".to_string(), self.client_id.clone());
        }
        if !self.client_secret.is_empty() {
            fields.insert("client_secret".to_string(), self.client_secret.clone());
        }
        fields.extend(self.extra_fields.clone());
        fields.insert("grant_type".to_string(), "refresh_token".to_string());

        let response = transport.send(&HttpRequest {
            method: "POST".to_string(),
            url: self.url.clone(),
            headers: vec![(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )],
            body: form_encode(&fields).into_bytes(),
        })?;
        if response.status >= 400 {
            return Err(format!("token refresh returned {}", response.status));
        }
        let document: Value = serde_json::from_slice(&response.body)
            .map_err(|error| format!("token refresh decode: {error}"))?;
        let field = if self.access_token_field.is_empty() {
            "access_token"
        } else {
            self.access_token_field.as_str()
        };
        if let Some(token) = document.get(field).and_then(Value::as_str) {
            if !token.is_empty() {
                auth.bearer_token = token.to_string();
            }
        }
        Ok(())
    }
}

/// Store every `Set-Cookie` on a response for the URL that produced it.
pub fn store_response_cookies(
    jar: &mut PersistentCookieJar,
    url: &str,
    headers: &[(String, String)],
) {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_lowercase))
        .unwrap_or_default();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("set-cookie") {
            if let Some(cookie) = parse_set_cookie(value, &host) {
                jar.add_cookie(cookie);
            }
        }
    }
}

fn parse_set_cookie(value: &str, host: &str) -> Option<StoredCookie> {
    let mut parts = value.split(';');
    let (name, cookie_value) = parts.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut cookie = StoredCookie {
        name: name.to_string(),
        value: cookie_value.trim().to_string(),
        domain: host.to_string(),
        path: "/".to_string(),
        ..StoredCookie::default()
    };
    // RFC 6265: Max-Age wins over Expires whichever comes first in the header.
    let mut max_age: Option<i64> = None;
    let mut expires: Option<i64> = None;
    for attribute in parts {
        let (key, value) = match attribute.split_once('=') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => (attribute.trim(), ""),
        };
        match key.to_ascii_lowercase().as_str() {
            "domain" if !value.is_empty() => {
                cookie.domain = value.trim_start_matches('.').to_lowercase();
            }
            "path" if !value.is_empty() => cookie.path = value.to_string(),
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "max-age" => {
                if let Ok(seconds) = value.parse::<i64>() {
                    max_age = Some(unix_now() + seconds.max(0));
                }
            }
            "expires" => expires = parse_cookie_date(value),
            _ => {}
        }
    }
    cookie.expires_at = max_age.or(expires);
    Some(cookie)
}

fn cookie_header_for(jar: &PersistentCookieJar, url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let cookies = jar.cookies_for(host, parsed.scheme(), parsed.path());
    if cookies.is_empty() {
        return None;
    }
    Some(
        cookies
            .iter()
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn resolve_location(base: &str, location: &str) -> Result<String, String> {
    url::Url::parse(base)
        .map_err(|error| error.to_string())?
        .join(location)
        .map(|url| url.to_string())
        .map_err(|error| error.to_string())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// `application/x-www-form-urlencoded`, with sorted keys like Go's `Values.Encode`.
pub fn form_encode(fields: &BTreeMap<String, String>) -> String {
    fields
        .iter()
        .map(|(key, value)| format!("{}={}", encode_component(key), encode_component(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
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
            ..StoredCookie::default()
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

    struct Fake {
        responses: Vec<HttpResponse>,
        requests: Vec<HttpRequest>,
    }

    impl Fake {
        fn new(responses: Vec<HttpResponse>) -> Self {
            Self {
                responses,
                requests: Vec::new(),
            }
        }
    }

    impl Transport for Fake {
        fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, String> {
            self.requests.push(request.clone());
            if self.responses.is_empty() {
                return Err("no canned response".to_string());
            }
            Ok(self.responses.remove(0))
        }
    }

    fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
        HttpResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect(),
            body: body.to_vec(),
        }
    }

    #[test]
    fn form_login_posts_the_fields_and_stores_the_session_cookie() {
        let mut config = AuthConfig {
            form_login: Some(FormLoginConfig {
                url: "https://app.test/login".into(),
                username: "user".into(),
                password: "pass".into(),
                username_field: "username".into(),
                password_field: "password".into(),
                extra_fields: BTreeMap::from([("csrf".to_string(), "tok".to_string())]),
                ..FormLoginConfig::default()
            }),
            ..AuthConfig::default()
        };
        let mut fake = Fake::new(vec![response(
            200,
            &[("Set-Cookie", "session=logged-in; Path=/; HttpOnly")],
            b"",
        )]);
        let mut jar = PersistentCookieJar::new();

        config.login(&mut fake, &mut jar).expect("login");

        assert_eq!(fake.requests.len(), 1);
        let post = &fake.requests[0];
        assert_eq!(post.method, "POST");
        assert_eq!(
            String::from_utf8_lossy(&post.body),
            "csrf=tok&password=pass&username=user"
        );
        assert!(header(&post.headers, "content-type")
            .expect("content type")
            .contains("x-www-form-urlencoded"));
        assert!(header(&post.headers, "user-agent").is_some());

        assert_eq!(jar.all_cookies().len(), 1);
        assert_eq!(jar.all_cookies()[0].name, "session");
        assert!(jar.all_cookies()[0].http_only);

        let headers = config.identity_headers(Some(&jar));
        assert!(headers
            .iter()
            .any(|(name, value)| name == "Cookie" && value == "session=logged-in"));
    }

    #[test]
    fn json_login_captures_a_dynamic_csrf_and_extracts_the_token() {
        let mut config = AuthConfig {
            form_login: Some(FormLoginConfig {
                url: "https://app.test/api/login".into(),
                username: "user".into(),
                password: "pass".into(),
                username_field: "user".into(),
                password_field: "pass".into(),
                pre_login_url: "https://app.test/".into(),
                csrf_selector: "csrf".into(),
                csrf_field: "CSRFToken".into(),
                content_type: "json".into(),
                token_json_path: "data.token".into(),
                ..FormLoginConfig::default()
            }),
            ..AuthConfig::default()
        };
        let mut fake = Fake::new(vec![
            response(
                200,
                &[("Set-Cookie", "csrf=dyn-token; Path=/")],
                br#"<meta name="csrf-token" content="dyn-token">"#,
            ),
            response(
                200,
                &[("Set-Cookie", "sid=s1; Path=/")],
                br#"{"data":{"token":"bearer-1"}}"#,
            ),
        ]);
        let mut jar = PersistentCookieJar::new();

        config.login(&mut fake, &mut jar).expect("login");

        assert_eq!(config.bearer_token, "bearer-1");
        let post = &fake.requests[1];
        assert_eq!(post.url, "https://app.test/api/login");
        assert!(header(&post.headers, "content-type")
            .expect("content type")
            .contains("application/json"));
        let payload: Value = serde_json::from_slice(&post.body).expect("payload");
        assert_eq!(payload["user"], "user");
        assert_eq!(payload["pass"], "pass");
        assert_eq!(payload["CSRFToken"], "dyn-token");
        assert!(
            header(&post.headers, "cookie")
                .expect("jar cookie")
                .contains("csrf=dyn-token"),
            "the pre-login cookie rides the login request"
        );

        let headers = config.identity_headers(Some(&jar));
        assert!(headers
            .iter()
            .any(|(name, value)| name == "Authorization" && value == "Bearer bearer-1"));
        assert!(headers
            .iter()
            .any(|(name, value)| name == "Cookie" && value.contains("sid=s1")));
    }

    #[test]
    fn a_rejected_login_is_not_an_error_and_leaves_the_jar_empty() {
        let mut config = AuthConfig {
            form_login: Some(FormLoginConfig {
                url: "https://app.test/login".into(),
                username_field: "user".into(),
                password_field: "pass".into(),
                ..FormLoginConfig::default()
            }),
            ..AuthConfig::default()
        };
        let mut fake = Fake::new(vec![response(401, &[], b"no")]);
        let mut jar = PersistentCookieJar::new();
        config
            .login(&mut fake, &mut jar)
            .expect("login returns nil");
        assert!(jar.all_cookies().is_empty());
        assert!(config.bearer_token.is_empty());
    }

    #[test]
    fn redirects_are_followed_and_their_cookies_captured() {
        let mut config = AuthConfig {
            form_login: Some(FormLoginConfig {
                url: "https://app.test/login".into(),
                username_field: "user".into(),
                password_field: "pass".into(),
                follow_redirects: true,
                ..FormLoginConfig::default()
            }),
            ..AuthConfig::default()
        };
        let mut fake = Fake::new(vec![
            response(
                302,
                &[("Location", "/home"), ("Set-Cookie", "a=1; Path=/")],
                b"",
            ),
            response(200, &[("Set-Cookie", "b=2; Path=/")], b"home"),
        ]);
        let mut jar = PersistentCookieJar::new();

        config.login(&mut fake, &mut jar).expect("login");

        assert_eq!(fake.requests[1].method, "GET");
        assert_eq!(fake.requests[1].url, "https://app.test/home");
        assert!(header(&fake.requests[1].headers, "cookie")
            .expect("cookie")
            .contains("a=1"));
        assert_eq!(jar.all_cookies().len(), 2);
    }

    #[test]
    fn refresh_promotes_the_returned_access_token() {
        let mut auth = AuthConfig::default();
        let config = TokenRefreshConfig {
            url: "https://app.test/token".into(),
            refresh_token: "r1".into(),
            access_token_field: "access_token".into(),
            ..TokenRefreshConfig::default()
        };
        let mut fake = Fake::new(vec![response(
            200,
            &[],
            br#"{"access_token":"new-token","expires_in":3600}"#,
        )]);
        config.refresh(&mut fake, &mut auth).expect("refresh");
        assert_eq!(auth.bearer_token, "new-token");
        assert_eq!(
            String::from_utf8_lossy(&fake.requests[0].body),
            "grant_type=refresh_token&refresh_token=r1"
        );

        let failing = TokenRefreshConfig {
            url: "https://app.test/token".into(),
            ..config
        };
        let mut denied = Fake::new(vec![response(400, &[], b"no")]);
        assert!(failing.refresh(&mut denied, &mut auth).is_err());
        assert_eq!(
            auth.bearer_token, "new-token",
            "a failed refresh keeps the old token"
        );
    }

    #[test]
    fn form_encoding_sorts_and_escapes_like_go() {
        let fields = BTreeMap::from([
            ("b key".to_string(), "c&d".to_string()),
            ("a".to_string(), "1".to_string()),
        ]);
        assert_eq!(form_encode(&fields), "a=1&b+key=c%26d");
    }

    #[test]
    fn set_cookie_attributes_are_parsed() {
        let cookie = parse_set_cookie(
            "sid=abc; Path=/app; Domain=.App.Test; Secure; HttpOnly; SameSite=Lax",
            "app.test",
        )
        .expect("cookie");
        assert_eq!(cookie.name, "sid");
        assert_eq!(cookie.value, "abc");
        assert_eq!(cookie.path, "/app");
        assert_eq!(cookie.domain, "app.test");
        assert!(cookie.secure);
        assert!(cookie.http_only);
    }

    #[test]
    fn an_expired_cookie_is_not_sent() {
        let mut jar = PersistentCookieJar::new();
        jar.add_cookie(StoredCookie {
            name: "old".to_string(),
            value: "1".to_string(),
            domain: "app.test".to_string(),
            path: "/".to_string(),
            expires_at: Some(unix_now() - 1),
            ..StoredCookie::default()
        });
        jar.add_cookie(StoredCookie {
            name: "new".to_string(),
            value: "2".to_string(),
            domain: "app.test".to_string(),
            path: "/".to_string(),
            expires_at: Some(unix_now() + 3600),
            ..StoredCookie::default()
        });
        let sent: Vec<&str> = jar
            .cookies_for("app.test", "https", "/")
            .iter()
            .map(|cookie| cookie.name.as_str())
            .collect();
        assert_eq!(sent, vec!["new"]);
    }

    #[test]
    fn max_age_wins_over_expires_and_http_dates_parse() {
        assert_eq!(
            parse_cookie_date("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        let cookie = parse_set_cookie(
            "sid=abc; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=3600",
            "app.test",
        )
        .expect("cookie");
        assert!(
            cookie.expires_at.is_some_and(|at| at > unix_now()),
            "Max-Age must win over a past Expires: {:?}",
            cookie.expires_at
        );

        let past = parse_set_cookie("sid=abc; Expires=Wed, 21 Oct 2015 07:28:00 GMT", "app.test")
            .expect("cookie");
        assert!(past.is_expired(unix_now()));
    }
}
