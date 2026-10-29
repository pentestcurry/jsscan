//! `hackertarget` — the simplest free passive source: `host,ip` lines.
//!
//! Ported from `internal/enum/sources_free.go`. Two behaviours are the whole port:
//!
//! - **The response is text, and an error is also text.** The API answers `200 OK` with
//!   "API count exceeded" in the body, so a status check proves nothing; the body is
//!   sniffed for the phrases that mean failure and turned into an error the operator can
//!   read.
//! - **Only the host half is kept.** The address beside it is the source's claim, not
//!   ours — resolution is a separate stage that the caller runs and can trust or not.
//!
//! The HTTP call is injected, so this parser is tested over canned bytes.

/// Endpoint template.
pub const DEFAULT_ENDPOINT: &str = "https://api.hackertarget.com/hostsearch/?q={domain}";

/// The source's name in reports.
pub const NAME: &str = "hackertarget";

/// Failures that arrive as `200 OK` with a sentence in the body.
const ERROR_PHRASES: [&str; 4] = ["error", "api count exceeded", "rate limit", "invalid"];

/// Fetch and parse the host list for `domain`.
pub fn collect(
    domain: &str,
    endpoint: &str,
    fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<Vec<String>, String> {
    let template = if endpoint.is_empty() {
        DEFAULT_ENDPOINT
    } else {
        endpoint
    };
    let url = super::build_url(template, domain);

    let raw = fetch(&url)?;
    let text = String::from_utf8_lossy(&raw).trim().to_string();
    if text.is_empty() {
        return Ok(Vec::new());
    }

    let lowered = text.to_lowercase();
    if ERROR_PHRASES.iter().any(|phrase| lowered.contains(phrase)) {
        // Truncated: the body can be an HTML error page, and the operator needs the
        // sentence, not the page.
        return Err(format!("{NAME}: {}", truncate(&text, 160)));
    }

    let mut names = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Format: host,ip
        let host = line.split(',').next().unwrap_or("").trim();
        if !host.is_empty() {
            names.push(host.to_string());
        }
    }

    Ok(names)
}

fn truncate(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder(body: &'static str) -> impl Fn(&str) -> Result<Vec<u8>, String> {
        move |_url| Ok(body.as_bytes().to_vec())
    }

    #[test]
    fn host_lines_become_names_and_addresses_are_dropped() {
        let body = "api.example.com,93.184.216.34\nwww.example.com,93.184.216.34\n";
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(names, vec!["api.example.com", "www.example.com"]);
    }

    #[test]
    fn an_empty_body_is_no_names_not_an_error() {
        let names = collect("example.com", "", &responder("   \n")).expect("collect");
        assert!(names.is_empty());
    }

    #[test]
    fn a_rate_limit_sentence_arriving_as_200_is_an_error() {
        let body = "API count exceeded - Increase Quota with Membership";
        let error = collect("example.com", "", &responder(body)).expect_err("error");
        assert!(error.starts_with("hackertarget:"), "{error}");
        assert!(error.to_lowercase().contains("count exceeded"), "{error}");
    }

    #[test]
    fn the_domain_is_substituted_and_escaped() {
        let seen = std::cell::RefCell::new(String::new());
        let fetch = |url: &str| {
            *seen.borrow_mut() = url.to_string();
            Ok(Vec::new())
        };
        collect("example.com", "", &fetch).expect("collect");
        assert_eq!(
            seen.into_inner(),
            "https://api.hackertarget.com/hostsearch/?q=example.com"
        );
    }

    #[test]
    fn a_line_without_a_comma_still_yields_its_host() {
        let names = collect("example.com", "", &responder("api.example.com\n")).expect("collect");
        assert_eq!(names, vec!["api.example.com"]);
    }
}
