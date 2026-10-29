//! Which targets to test first, and with which template tags.
//!
//! Two measured facts shape this module. The default tag set costs ~1,366 requests per
//! target against a local server; the previous broad set cost 12,978, which put a
//! 500-target pass twelve hours behind a fifteen-minute stage. And a crawl finds one
//! `/users/123` per id it saw; structural path deduplication turns those into a single
//! `/users/{int}` so the expensive templates are not spent on the same shape forty times.
//!
//! Ported from `internal/nuclei/nuclei.go` (`TechTemplateMap`, `SelectTemplatesForTech`,
//! `PrioritizeTargets`, `normalizePathPattern`, `mergeTags`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

/// A target with its technology hints and computed priority.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmartTarget {
    pub url: String,
    pub host: String,
    pub tech_hints: Vec<String>,
    /// Higher is more important. 0 until [`prioritize_targets`] has run.
    pub priority: i32,
}

/// Technology names this crate knows, in the Go map's order.
///
/// `tech_tags` treats the name case-insensitively; the map itself is lowercase because
/// that is how the lookup normalises it.
pub const TECH_TECHNOLOGIES: [&str; 28] = [
    "nginx",
    "apache",
    "iis",
    "caddy",
    "traefik",
    "haproxy",
    "cloudflare",
    "aws_cloudfront",
    "fastly",
    "akamai",
    "google_cloud",
    "azure",
    "vercel",
    "netlify",
    "heroku",
    "kong",
    "php",
    "python",
    "nodejs",
    "nextjs",
    "react",
    "vue",
    "angular",
    "webpack",
    "letsencrypt",
    "digicert",
    "proxy",
    "waf",
];

/// The tags a technology earns, or `None` when it is not one we know.
pub fn tech_tags(technology: &str) -> Option<&'static [&'static str]> {
    let tags: &'static [&'static str] = match technology.to_lowercase().as_str() {
        // Web servers.
        "nginx" => &["web-server", "nginx", "misconfiguration"],
        "apache" => &["web-server", "apache", "misconfiguration"],
        "iis" => &["web-server", "iis", "misconfiguration"],
        "caddy" => &["web-server", "caddy", "misconfiguration"],
        "traefik" => &["web-server", "traefik", "misconfiguration"],
        "haproxy" => &["web-server", "haproxy", "misconfiguration"],
        // Cloud/CDN.
        "cloudflare" => &["cdn", "cloudflare", "waf", "misconfiguration"],
        "aws_cloudfront" => &["cdn", "aws", "cloudfront", "misconfiguration"],
        "fastly" => &["cdn", "fastly", "misconfiguration"],
        "akamai" => &["cdn", "akamai", "misconfiguration"],
        "google_cloud" => &["cloud", "gcp", "misconfiguration"],
        "azure" => &["cloud", "azure", "misconfiguration"],
        // Platforms.
        "vercel" => &["cloud", "vercel", "misconfiguration"],
        "netlify" => &["cloud", "netlify", "misconfiguration"],
        "heroku" => &["cloud", "heroku", "misconfiguration"],
        // API gateways.
        "kong" => &["api-gateway", "kong", "misconfiguration"],
        // Languages/frameworks.
        "php" => &["php", "webapp", "misconfiguration", "exposure"],
        "python" => &[
            "python",
            "django",
            "flask",
            "fastapi",
            "webapp",
            "misconfiguration",
        ],
        "nodejs" => &["nodejs", "express", "webapp", "misconfiguration"],
        "nextjs" => &["nextjs", "react", "webapp", "misconfiguration"],
        "react" => &["react", "webapp", "misconfiguration"],
        "vue" => &["vue", "webapp", "misconfiguration"],
        "angular" => &["angular", "webapp", "misconfiguration"],
        "webpack" => &["webpack", "misconfiguration", "exposure"],
        // Security.
        "letsencrypt" => &["ssl", "tls"],
        "digicert" => &["ssl", "tls"],
        // Proxy/WAF.
        "proxy" => &["proxy", "waf", "misconfiguration"],
        "waf" => &["waf", "misconfiguration"],
        _ => return None,
    };
    Some(tags)
}

/// Every tag the pass should run: the technology's own, then the measured fallback set.
///
/// The fallback is what every group runs whatever the target's stack. The broad families
/// (`cve`, `vuln`, `exposure`, `rce`, `sqli`, `xss`, `lfi`) are deliberately absent: CVE
/// matching alone is 6,682 requests for one target, so it is the operator's call.
pub fn select_templates_for_tech(tech_hints: &[String]) -> Vec<String> {
    let mut seen: BTreeMap<String, ()> = BTreeMap::new();
    let mut templates: Vec<String> = Vec::new();

    for tech in tech_hints {
        if let Some(tags) = tech_tags(tech) {
            for tag in tags {
                if seen.insert((*tag).to_string(), ()).is_none() {
                    templates.push((*tag).to_string());
                }
            }
        }
    }

    for tag in [
        "misconfiguration",
        "default-login",
        "auth-bypass",
        "idor",
        "rfi",
        "ssrf",
    ] {
        if seen.insert(tag.to_string(), ()).is_none() {
            templates.push(tag.to_string());
        }
    }

    templates
}

/// Score every target, drop structural duplicates, and sort by priority.
///
/// Ties are broken by URL so the order is stable; Go's `sort.Slice` leaves them
/// arbitrary, which makes a truncated pass differ between two identical runs.
pub fn prioritize_targets(targets: &[SmartTarget]) -> Vec<SmartTarget> {
    let mut scored: Vec<SmartTarget> = targets.to_vec();
    for target in &mut scored {
        let mut priority = 0;
        for tech in &target.tech_hints {
            priority += match tech.to_lowercase().as_str() {
                "nginx" | "apache" | "iis" | "caddy" => 10,
                "cloudflare" | "aws_cloudfront" | "fastly" | "akamai" => 8,
                "php" | "python" | "nodejs" | "nextjs" => 15,
                "react" | "vue" | "angular" | "webpack" => 5,
                "kong" | "traefik" | "haproxy" => 12,
                "vercel" | "netlify" | "heroku" => 6,
                "letsencrypt" | "digicert" => 3,
                _ => 1,
            };
        }

        if let Ok(parsed) = Url::parse(&target.url) {
            let path = parsed.path();
            // Seed root gets high priority.
            if path == "/" {
                priority += 20;
            }
            let lower = path.to_lowercase();
            if [
                "/api/",
                "/v1/",
                "/v2/",
                "/v3/",
                "/graphql",
                "/admin",
                "/internal",
                "/auth",
                "/webhook",
            ]
            .iter()
            .any(|marker| lower.contains(marker))
            {
                priority += 15;
            }
            if [
                "/swagger",
                "/openapi",
                "/health",
                "/metrics",
                "/debug",
                "/actuator",
            ]
            .iter()
            .any(|marker| lower.contains(marker))
            {
                priority += 10;
            }
        }
        target.priority = priority;
    }

    // Structural path deduplication: one `/users/{int}` per host, keeping the best.
    let mut best: BTreeMap<(String, String), SmartTarget> = BTreeMap::new();
    for target in scored {
        let Ok(parsed) = Url::parse(&target.url) else {
            continue;
        };
        let key = (target.host.clone(), normalize_path_pattern(parsed.path()));
        match best.get(&key) {
            Some(existing) if existing.priority >= target.priority => {}
            _ => {
                best.insert(key, target);
            }
        }
    }

    let mut deduped: Vec<SmartTarget> = best.into_values().collect();
    deduped.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then_with(|| left.url.cmp(&right.url))
    });
    deduped
}

/// Replace dynamic path segments with placeholders, for structural deduplication.
///
/// `/users/123` and `/users/456` are one shape; a template that fires on one fires on
/// both, and running it twice spends the stage budget for nothing.
pub fn normalize_path_pattern(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }
    let mut segments: Vec<String> = path.split('/').map(str::to_string).collect();
    for segment in &mut segments {
        if segment.is_empty() {
            continue;
        }
        if uuid_re().is_match(segment) {
            *segment = "{uuid}".to_string();
            continue;
        }
        if numeric_re().is_match(segment) {
            *segment = "{int}".to_string();
            continue;
        }
        if hex_hash_re().is_match(segment) {
            *segment = "{hash}".to_string();
            continue;
        }
        if hash_like_re().is_match(segment) {
            *segment = "{hash}".to_string();
        }
    }
    segments.join("/")
}

/// The union of two tag lists, lowercased, de-duplicated and sorted.
///
/// Sorted because the joined key is what groups targets: two ways of writing the same set
/// must not become two nuclei invocations.
pub fn merge_tags(first: &[String], second: &[String]) -> Vec<String> {
    let mut seen: BTreeMap<String, ()> = BTreeMap::new();
    for tag in first.iter().chain(second.iter()) {
        let normalised = tag.trim().to_lowercase();
        if normalised.is_empty() {
            continue;
        }
        seen.insert(normalised, ());
    }
    seen.into_keys().collect()
}

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("uuid")
    })
}

fn numeric_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d+$").expect("numeric"))
}

fn hex_hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{32,}$").expect("hex"))
}

fn hash_like_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9]{20,}$").expect("hash-like"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(url: &str, host: &str, tech: &[&str]) -> SmartTarget {
        SmartTarget {
            url: url.to_string(),
            host: host.to_string(),
            tech_hints: tech.iter().map(|tech| tech.to_string()).collect(),
            priority: 0,
        }
    }

    #[test]
    fn the_default_set_stays_inside_the_stage_budget() {
        let tags = select_templates_for_tech(&["cloudflare".to_string(), "react".to_string()]);

        for wanted in [
            "misconfiguration",
            "default-login",
            "auth-bypass",
            "idor",
            "rfi",
            "ssrf",
        ] {
            assert!(
                tags.iter().any(|tag| tag == wanted),
                "{tags:?} are missing {wanted}"
            );
        }
        for expensive in ["cve", "vuln", "exposure", "rce", "sqli", "xss", "lfi"] {
            assert!(
                !tags.iter().any(|tag| tag == expensive),
                "{tags:?} include {expensive} — 6,682 requests per target for cve alone"
            );
        }
    }

    #[test]
    fn the_tech_tags_ride_along() {
        let tags = select_templates_for_tech(&["nginx".to_string()]);
        for wanted in ["nginx", "web-server", "misconfiguration"] {
            assert!(tags.iter().any(|tag| tag == wanted), "{tags:?}");
        }
    }

    #[test]
    fn no_tag_appears_twice() {
        let tags = select_templates_for_tech(&[
            "nginx".to_string(),
            "misconfiguration".to_string(),
            "cloudflare".to_string(),
        ]);
        let mut seen = std::collections::BTreeSet::new();
        for tag in &tags {
            assert!(seen.insert(tag), "tag {tag} appears twice in {tags:?}");
        }
    }

    #[test]
    fn dynamic_path_segments_are_placeholders() {
        for (input, expected) in [
            ("/", "/"),
            ("", "/"),
            ("/users/123", "/users/{int}"),
            ("/api/550e8400-e29b-41d4-a716-446655440000", "/api/{uuid}"),
            ("/files/0123456789abcdef0123456789abcdef", "/files/{hash}"),
            ("/api/v1/users", "/api/v1/users"),
            (
                "/items/550e8400-e29b-41d4-a716-446655440000",
                "/items/{uuid}",
            ),
            (
                "/data/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "/data/{hash}",
            ),
            ("/search?q=test", "/search?q=test"),
        ] {
            assert_eq!(normalize_path_pattern(input), expected, "{input}");
        }
    }

    #[test]
    fn one_dynamic_path_per_host_survives_deduplication() {
        let targets = vec![
            target("https://example.com/users/123", "example.com", &["nginx"]),
            target("https://example.com/users/456", "example.com", &["nginx"]),
            target(
                "https://example.com/api/v1/users",
                "example.com",
                &["nginx"],
            ),
            target("https://example.com/", "example.com", &["nginx"]),
            target("https://other.com/admin", "other.com", &["apache"]),
        ];

        let result = prioritize_targets(&targets);

        let user_paths = result
            .iter()
            .filter(|t| t.url.starts_with("https://example.com/users/"))
            .count();
        assert_eq!(user_paths, 1, "one /users/{{int}} per host");
        assert_eq!(result.len(), 4);

        let root = result
            .iter()
            .find(|t| t.url == "https://example.com/")
            .expect("root survives");
        assert!(
            root.priority >= 30,
            "nginx(10) + root(20), got {}",
            root.priority
        );
    }

    #[test]
    fn priority_scores_the_stack_and_the_path() {
        let targets = vec![
            target("https://example.com/", "example.com", &["nginx", "php"]),
            target(
                "https://example.com/api/v1/users",
                "example.com",
                &["nginx"],
            ),
            target("https://example.com/about", "example.com", &["nginx"]),
        ];

        let result = prioritize_targets(&targets);

        assert_eq!(result[0].url, "https://example.com/");
        assert_eq!(result[0].priority, 45, "nginx 10 + php 15 + root 20");
        assert_eq!(result[1].url, "https://example.com/api/v1/users");
        assert_eq!(result[2].url, "https://example.com/about");
    }

    #[test]
    fn merging_is_case_insensitive_deduplicated_and_sorted() {
        let merged = merge_tags(
            &["Beta".to_string(), "alpha".to_string(), " ".to_string()],
            &["ALPHA".to_string(), "gamma".to_string()],
        );
        assert_eq!(merged, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn an_unknown_technology_only_gets_the_fallback_set() {
        let tags = select_templates_for_tech(&["unknown-stack".to_string()]);
        assert_eq!(
            tags,
            vec![
                "misconfiguration",
                "default-login",
                "auth-bypass",
                "idor",
                "rfi",
                "ssrf"
            ]
        );
    }
}
