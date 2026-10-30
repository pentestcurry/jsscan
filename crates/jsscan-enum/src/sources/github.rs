//! `github-code` — public code search, harvested for names under the scan domain.
//!
//! Ported from `internal/enum/github.go`. Selectable, never recommended:
//!
//! - it needs the operator's PAT (`JSSCAN_GITHUB_TOKEN`); without it this returns nothing
//!   and makes **no request**, because a missing credential is not a failure;
//! - GitHub's code search allows ten requests a minute, so one query is the whole budget;
//! - a snippet is never evidence of a secret. Only hostnames under the scan domain leave
//!   this module; the snippet text stays here.
//!
//! The transport takes headers because the API needs a bearer token and an accept type;
//! that is the only source in this crate with a signed request.

pub const API_BASE: &str = "https://api.github.com";
pub const NAME: &str = "github-code";
/// Most names one query may contribute.
pub const CAP: usize = 200;

/// A signed GET: URL, extra headers, body.
pub type SignedFetch<'a> = dyn Fn(&str, &[(String, String)]) -> Result<Vec<u8>, String> + 'a;

#[derive(serde::Deserialize)]
struct SearchResponse {
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(serde::Deserialize)]
struct Item {
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    text_matches: Vec<TextMatch>,
}

#[derive(serde::Deserialize)]
struct TextMatch {
    #[serde(default)]
    fragment: String,
}

/// The search URL for `domain`, so a caller can prefetch the body before parsing.
pub fn search_url(domain: &str) -> String {
    let domain = domain.trim().to_lowercase();
    format!("{API_BASE}/search/code?q=%22{domain}%22&per_page=100")
}

/// The headers the search request needs, or none when no token is configured.
pub fn request_headers() -> Vec<(String, String)> {
    let token = std::env::var("JSSCAN_GITHUB_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    if token.is_empty() {
        return Vec::new();
    }
    vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        (
            "accept".to_string(),
            "application/vnd.github.text-match+json".to_string(),
        ),
        ("x-github-api-version".to_string(), "2022-11-28".to_string()),
        ("user-agent".to_string(), "jsscan/1.0".to_string()),
    ]
}

/// Search public code for `domain` and keep only names under it.
pub fn collect(domain: &str, fetch: &SignedFetch<'_>) -> Result<Vec<String>, String> {
    let token = std::env::var("JSSCAN_GITHUB_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    if token.is_empty() {
        // No request at all: a scan without a token must not spend a GitHub API call.
        return Ok(Vec::new());
    }
    let domain = domain.trim().to_lowercase();
    if domain.is_empty() {
        return Ok(Vec::new());
    }

    let url = search_url(&domain);
    let raw = fetch(&url, &request_headers())?;
    let document: SearchResponse =
        serde_json::from_slice(&raw).map_err(|error| format!("{NAME}: decode: {error}"))?;

    let pattern = format!(
        r"(?i)\b((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{})\b",
        regex::escape(&domain)
    );
    let matcher = regex::Regex::new(&pattern).map_err(|error| format!("{NAME}: {error}"))?;

    let mut seen = std::collections::HashSet::new();
    let mut names: Vec<String> = Vec::new();
    for item in &document.items {
        if names.len() >= CAP {
            break;
        }
        harvest(&matcher, &domain, &item.html_url, &mut seen, &mut names);
        harvest(&matcher, &domain, &item.path, &mut seen, &mut names);
        for text_match in &item.text_matches {
            harvest(
                &matcher,
                &domain,
                &text_match.fragment,
                &mut seen,
                &mut names,
            );
        }
    }
    Ok(names)
}

fn harvest(
    matcher: &regex::Regex,
    apex: &str,
    text: &str,
    seen: &mut std::collections::HashSet<String>,
    names: &mut Vec<String>,
) {
    for captures in matcher.captures_iter(text) {
        if names.len() >= CAP {
            return;
        }
        let name = captures[1].trim_end_matches('.').to_lowercase();
        if name == apex || !seen.insert(name.clone()) {
            continue;
        }
        names.push(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn without_a_token_no_request_is_made() {
        let _guard = lock();
        std::env::remove_var("JSSCAN_GITHUB_TOKEN");
        let called = std::cell::Cell::new(false);
        let fetch = |_url: &str, _headers: &[(String, String)]| -> Result<Vec<u8>, String> {
            called.set(true);
            Ok(Vec::new())
        };
        let names = collect("example.com", &fetch).expect("collect");
        assert!(names.is_empty());
        assert!(!called.get(), "a missing token must not spend a call");
    }

    #[test]
    fn names_come_out_of_fragments_and_apex_is_dropped() {
        let _guard = lock();
        std::env::set_var("JSSCAN_GITHUB_TOKEN", "test-token");
        let body = br#"{"items":[{
            "html_url":"https://github.com/org/repo/blob/main/config.js",
            "path":"config.js",
            "text_matches":[{"fragment":"api.example.com and example.com and API.Example.com"}]
        }]}"#;
        let fetch = |_url: &str, _headers: &[(String, String)]| -> Result<Vec<u8>, String> {
            Ok(body.to_vec())
        };
        let names = collect("example.com", &fetch).expect("collect");
        std::env::remove_var("JSSCAN_GITHUB_TOKEN");
        assert_eq!(names, vec!["api.example.com"]);
    }

    #[test]
    fn the_request_carries_the_bearer_token() {
        let _guard = lock();
        std::env::set_var("JSSCAN_GITHUB_TOKEN", "abc123");
        let seen = std::cell::RefCell::new(Vec::new());
        let fetch = |_url: &str, headers: &[(String, String)]| -> Result<Vec<u8>, String> {
            *seen.borrow_mut() = headers.to_vec();
            Ok(br#"{"items":[]}"#.to_vec())
        };
        collect("example.com", &fetch).expect("collect");
        std::env::remove_var("JSSCAN_GITHUB_TOKEN");
        let headers = seen.into_inner();
        assert!(headers
            .iter()
            .any(|(name, value)| name == "authorization" && value == "Bearer abc123"));
    }
}
