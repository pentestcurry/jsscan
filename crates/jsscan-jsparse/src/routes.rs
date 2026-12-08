//! Route-candidate extraction: the acceptance rules, independent of the AST.
//!
//! Ported from `internal/crawl/jsroutes.go`. The AST walk that feeds it comes next;
//! everything here is the part that decides whether a candidate is a route at all,
//! and it is written first because it is where the false positives live:
//!
//! - **`EXPR` collapses to one placeholder.** `jsluice` rewrites a non-literal
//!   operand in a concatenation to `EXPR`, so `fetch("/api/v1/" + id)` yields
//!   `/api/v1/EXPR`. That is not a path a server can serve, but the *shape* is
//!   testable — the verifier hydrates placeholders from observed values — so it
//!   becomes `/api/v1/{}` rather than being thrown away. Adjacent operands collapse
//!   to a single `{}`, and a leftover `EXPR` anywhere means the literal was only part
//!   of a larger expression: reject.
//! - **Relative paths must start at the origin.** A bare string literal like `"fn"`
//!   is not a route.
//! - **Absolute URLs must point at an in-scope host.** A bundle that names a
//!   third-party API is recording a URL, not a route of this application.
//! - **Template literals are how modern SPAs build paths,** and a template is not a
//!   quoted string: `${…}` collapses to `{}`, and a leading substitution is dropped so
//!   `${API}/api/v4/x` yields `/api/v4/x`.

/// The placeholder a concatenation operand becomes.
pub const EXPR_TOKEN: &str = "EXPR";

/// One route candidate, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    pub host: String,
    pub url: String,
    pub kind: &'static str,
    pub source: String,
    pub method: String,
    pub candidate_type: String,
    pub unverified: bool,
}

/// Collapse concatenation placeholders into a single `{}`.
pub fn collapse_expr(raw: &str) -> String {
    let doubled = format!("{EXPR_TOKEN}{EXPR_TOKEN}");
    raw.replace(&doubled, "{}").replace(EXPR_TOKEN, "{}")
}

/// Reject candidate strings that cannot be a real endpoint.
pub fn plausible_route(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 2048 {
        return false;
    }
    !raw.contains(EXPR_TOKEN)
}

/// Convert a raw template literal (including its backticks) into a candidate path,
/// replacing each `${…}` substitution with one `{}`.
///
/// An unterminated substitution means the literal is truncated, so the answer is
/// empty rather than a half-path.
pub fn template_literal_path(content: &str) -> String {
    let trimmed = content.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'`' || bytes[bytes.len() - 1] != b'`' {
        return String::new();
    }
    let inner = &trimmed[1..trimmed.len() - 1];

    let mut out = String::with_capacity(inner.len());
    let chars: Vec<char> = inner.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '$' && index + 1 < chars.len() && chars[index + 1] == '{' {
            let mut depth = 1usize;
            let mut cursor = index + 2;
            while cursor < chars.len() && depth > 0 {
                match chars[cursor] {
                    '{' => depth += 1,
                    '}' => depth -= 1,
                    _ => {}
                }
                cursor += 1;
            }
            if depth != 0 {
                return String::new();
            }
            out.push_str("{}");
            index = cursor;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn is_absolute(raw: &str) -> bool {
    scheme_stripped(raw).len() != raw.len()
}

/// The URL without its scheme, or the input unchanged when it carries none.
fn scheme_stripped(raw: &str) -> &str {
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = raw.strip_prefix(scheme) {
            return rest;
        }
    }
    raw
}

/// The host of an absolute URL: scheme stripped, userinfo dropped, port stripped,
/// lowercased. IPv6 literals keep their brackets.
fn hostname_of(raw: &str) -> String {
    let rest = scheme_stripped(raw);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        // [::1]:8080 → [::1]
        match stripped.find(']') {
            Some(end) => &authority[..end + 2],
            None => authority,
        }
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.to_lowercase()
}

/// The path component; empty means the URL names a host and nothing to fetch.
fn path_of(raw: &str) -> &str {
    let rest = if is_absolute(raw) {
        let after_scheme = scheme_stripped(raw);
        match after_scheme.find(['/', '?', '#']) {
            Some(index) if after_scheme.as_bytes()[index] == b'/' => &after_scheme[index..],
            _ => "",
        }
    } else {
        raw
    };
    match rest.find(['?', '#']) {
        Some(index) => &rest[..index],
        None => rest,
    }
}

/// Apply the acceptance rules and, when the candidate survives, hand it back.
///
/// `in_scope` holds lowercased hostnames the crawl may touch. `seen` dedupes on
/// `host\0url`, exactly as the Go collector does.
pub fn accept(
    raw: &str,
    method: &str,
    candidate_type: &str,
    source_url: &str,
    source_host: &str,
    in_scope: &[String],
    seen: &mut std::collections::HashSet<String>,
) -> Option<RouteCandidate> {
    let raw = collapse_expr(raw.trim());
    if !plausible_route(&raw) {
        return None;
    }
    if path_of(&raw).is_empty() {
        return None;
    }
    // A protocol-relative URL is neither an origin path nor an absolute URL.
    if raw.starts_with("//") {
        return None;
    }

    let host = if is_absolute(&raw) {
        let host = hostname_of(&raw);
        if !in_scope.contains(&host) {
            return None;
        }
        host
    } else {
        if !raw.starts_with('/') {
            // "fn" is a string literal, not a route.
            return None;
        }
        source_host.to_lowercase()
    };

    let key = format!("{host}\0{raw}");
    if !seen.insert(key) {
        return None;
    }

    Some(RouteCandidate {
        host,
        url: raw,
        kind: "route",
        source: source_url.to_string(),
        method: method.to_uppercase(),
        candidate_type: candidate_type.to_string(),
        unverified: true,
    })
}
