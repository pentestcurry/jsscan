//! The crawl as one call: seeds, robots, the loop.
//!
//! Everything that decides *whether* a URL is fetched lives below this module; this is
//! the assembly, and it is deliberately thin. The pieces it joins are each tested on
//! their own, and the join itself is tested only where it can be: the redirect policy
//! and the robots wiring.
//!
//! **Redirects are per-stage policy, not HTTP fact.** The crawl follows up to five
//! same-host hops — a site that redirects `/old` to `/new` is one site — while the
//! probes follow none, because a probe that chases a redirect is measuring a different
//! endpoint than the one it recorded. A redirect to another host is never followed: it
//! leaves the scope, and scope is the thing the whole tool is built to respect.

use std::sync::atomic::AtomicBool;

use jsscan_net::client::ClientProfile;
use url::Url;

use crate::budget::{BodyBudget, Cap};
use crate::discover::discover;
use crate::engine::{run, Outcome};
use crate::fetch_url::fetch;
use crate::frontier::{Frontier, FrontierItem};
use crate::normalize::{normalize_url, priority_of, same_host};
use crate::robots::{parse_policy, Rule};

/// The crawl's redirect budget.
pub const CRAWL_REDIRECTS: u32 = 5;

/// Where a response sends the crawler, if anywhere.
///
/// `hops` is how many redirects have already been followed. The probes pass
/// `CRAWL_REDIRECTS` so that the first redirect is refused by the same rule that stops
/// the sixth.
pub fn follow(status: u16, location: Option<&str>, base: &str, hops: u32) -> Option<String> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    if hops >= CRAWL_REDIRECTS {
        return None;
    }
    let location = location?.trim();
    if location.is_empty() {
        return None;
    }
    let base_url = Url::parse(base).ok()?;
    let target = base_url.join(location).ok()?;
    let target = target.to_string();
    if !same_host(base, &target) {
        // A cross-host redirect leaves the scope. Recorded by the caller, never followed.
        return None;
    }
    Some(target)
}

/// Run a crawl over `seeds`.
///
/// `robots` is supplied per host by the caller: fetching it here would mean the loop
/// performs requests the request cap does not see, which is exactly the accounting the
/// cap exists to make honest.
pub fn crawl(
    seeds: &[String],
    profile: &ClientProfile,
    user_agent: &str,
    robots: &[Rule],
    max_requests: u64,
    workers: usize,
    stop: &AtomicBool,
) -> Outcome {
    let mut frontier = Frontier::new();
    for seed in seeds {
        let Some(url) = frontier_seed(seed) else {
            continue;
        };
        frontier.push(url);
    }

    run(
        &mut frontier,
        &BodyBudget::new(),
        &Cap::new(max_requests),
        stop,
        workers,
        |url| fetch(url, profile, user_agent),
        |url, fetched, parent_depth| discover(url, fetched, robots, parent_depth),
    )
}

/// A seed, normalised, with its ladder priority.
fn frontier_seed(seed: &str) -> Option<FrontierItem> {
    let normalized = normalize_url(seed);
    if normalized.is_empty() {
        return None;
    }
    let parsed = Url::parse(&normalized).ok()?;
    Some(FrontierItem {
        url: normalized.clone(),
        host: parsed.host_str()?.to_string(),
        scheme: parsed.scheme().to_string(),
        source: "seed".to_string(),
        depth: 0,
        priority: priority_of(&normalized),
    })
}

/// Fetch and parse a host's robots policy. Failures are an empty policy — a host whose
/// `robots.txt` cannot be read has not forbidden anything it said.
pub fn robots_for(origin: &str, profile: &ClientProfile, user_agent: &str) -> Vec<Rule> {
    let url = format!("{}/robots.txt", origin.trim_end_matches('/'));
    match fetch(&url, profile, user_agent) {
        Ok(fetched) if fetched.status == 200 => {
            parse_policy(&String::from_utf8_lossy(&fetched.body))
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_same_host_redirect_is_followed() {
        let next = follow(301, Some("/new"), "https://a.test/old", 0);
        assert_eq!(next.as_deref(), Some("https://a.test/new"));
    }

    #[test]
    fn a_relative_location_resolves_against_the_base() {
        let next = follow(302, Some("b"), "https://a.test/a/", 0);
        assert_eq!(next.as_deref(), Some("https://a.test/a/b"));
    }

    #[test]
    fn a_cross_host_redirect_is_refused() {
        let next = follow(302, Some("https://other.test/x"), "https://a.test/", 0);
        assert_eq!(next, None, "a redirect must not widen the scope");
    }

    #[test]
    fn the_hop_budget_is_exact() {
        assert!(follow(302, Some("/x"), "https://a.test/", CRAWL_REDIRECTS - 1).is_some());
        assert_eq!(
            follow(302, Some("/x"), "https://a.test/", CRAWL_REDIRECTS),
            None,
            "the sixth hop is refused"
        );
    }

    #[test]
    fn non_redirect_statuses_are_not_followed() {
        assert_eq!(follow(200, Some("/x"), "https://a.test/", 0), None);
        assert_eq!(follow(404, Some("/x"), "https://a.test/", 0), None);
    }

    #[test]
    fn a_seed_takes_its_priority_from_the_ladder() {
        let seed = frontier_seed("https://a.test/robots.txt").expect("seed");
        assert_eq!(seed.priority, 0);
        assert_eq!(seed.depth, 0);
        assert_eq!(seed.source, "seed");
    }
}
