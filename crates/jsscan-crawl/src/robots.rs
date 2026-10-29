//! The robots.txt policy parser and matcher.
//!
//! Ported from `parseRobotsPolicy`, `compileRobotsPattern` and `allowedByRobots` in
//! `internal/crawl/extract.go`.
//!
//! Three rules decide whether the crawler honours a target's stated policy:
//!
//! - **Only our own group is active.** A group is honoured when its agent is `*` or
//!   its lowercased name appears inside our user-agent string — the scanner declares
//!   itself, so a site that names it gets the stricter reading.
//! - **Specificity, not order.** The longest matching rule wins, measured as pattern
//!   length minus wildcards; `Allow` wins a tie. A parser that honours the first match
//!   or the last match will crawl paths the site disallowed.
//! - **An empty `Disallow` means "nothing disallowed".** Treating it as a rule that
//!   blocks everything is the classic way to crawl nothing.

/// The crawler's declared identity, matched against a group's agent line.
pub const USER_AGENT: &str = "jsscan/1.0 (authorized security assessment)";
/// A policy that names more rules than this is not a robots file.
pub const MAX_RULES: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Directive {
    Allow,
    Disallow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub directive: Directive,
    /// The pattern with `*` wildcards kept as-is.
    pub pattern: String,
}

impl Rule {
    /// Longest wins, wildcards count for nothing.
    pub fn specificity(&self) -> usize {
        self.pattern.len() - self.pattern.matches('*').count()
    }
}

/// Parse the rules that apply to this crawler.
///
/// Group semantics, copied from the Go parser after reading it rather than inferred
/// from a summary — the first version of this function got all three wrong:
///
/// - `agents` accumulates **every** `user-agent` line in the group, and the group is
///   active if any of them matches ours. A group listing `*` and `otherbot` applies.
/// - A new group starts when a `user-agent` line arrives **after directives have been
///   seen**. A blank line does not end a group.
/// - The 1000-rule cap counts flushed **plus** pending rules.
pub fn parse_policy(body: &str) -> Vec<Rule> {
    let mut rules: Vec<Rule> = Vec::new();
    let mut pending: Vec<Rule> = Vec::new();
    let mut agents: Vec<String> = Vec::new();
    let mut active = false;
    let mut had_directive = false;

    for raw in body.lines() {
        let line = match raw.find('#') {
            Some(index) => &raw[..index],
            None => raw,
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let field = field.trim().to_lowercase();
        let value = value.trim();

        match field.as_str() {
            "user-agent" => {
                if had_directive {
                    rules.append(&mut pending);
                    agents.clear();
                    active = false;
                    had_directive = false;
                }
                agents.push(value.to_lowercase());
                if value == "*" || agent_matches(value) {
                    active = true;
                }
            }
            "allow" | "disallow" => {
                if agents.is_empty() {
                    continue;
                }
                had_directive = true;
                if !active || value.is_empty() || rules.len() + pending.len() >= MAX_RULES {
                    continue;
                }
                pending.push(Rule {
                    directive: if field == "allow" {
                        Directive::Allow
                    } else {
                        Directive::Disallow
                    },
                    pattern: value.to_string(),
                });
            }
            _ => {}
        }
    }

    rules.append(&mut pending);
    rules
}

fn agent_matches(value: &str) -> bool {
    let value = value.trim().to_lowercase();
    value == "*" || USER_AGENT.contains(&value)
}

/// Is `path` allowed by these rules?
///
/// The most specific matching rule decides; `Allow` wins a tie.
pub fn allowed(path: &str, rules: &[Rule]) -> bool {
    let mut best: Option<&Rule> = None;

    for rule in rules {
        if !matches(rule, path) {
            continue;
        }
        match best {
            None => best = Some(rule),
            Some(current) => {
                let rule_score = rule.specificity();
                let current_score = current.specificity();
                if rule_score > current_score
                    || (rule_score == current_score && rule.directive == Directive::Allow)
                {
                    best = Some(rule);
                }
            }
        }
    }

    match best {
        Some(rule) => rule.directive == Directive::Allow,
        None => true,
    }
}

/// Glob match: `*` matches any run of characters, everything else is literal, and a
/// trailing `$` anchors the end.
fn matches(rule: &Rule, path: &str) -> bool {
    let mut pattern = rule.pattern.as_str();
    let anchored = pattern.ends_with('$') && !pattern.ends_with("\\$");
    if anchored {
        pattern = &pattern[..pattern.len() - 1];
    }

    let segments: Vec<&str> = pattern.split('*').collect();
    if segments.len() == 1 {
        // No wildcard: a prefix match unless anchored.
        return if anchored {
            path == pattern
        } else {
            path.starts_with(pattern)
        };
    }

    let mut cursor = 0usize;
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            continue;
        }
        if index == 0 {
            if !path[cursor..].starts_with(segment) {
                return false;
            }
            cursor += segment.len();
            continue;
        }
        match path[cursor..].find(segment) {
            Some(found) => cursor += found + segment.len(),
            None => return false,
        }
    }

    if anchored {
        let last = segments.last().copied().unwrap_or("");
        return path.ends_with(last);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_own_group_and_the_wildcard_group_both_apply() {
        let rules = parse_policy(
            "User-agent: *\nDisallow: /private\n\nUser-agent: otherbot\nDisallow: /elsewhere\n",
        );
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "/private");
    }

    #[test]
    fn an_empty_disallow_disallows_nothing() {
        let rules = parse_policy("User-agent: *\nDisallow:\n");
        assert!(
            rules.is_empty(),
            "an empty Disallow must not block the site"
        );
        assert!(allowed("/anything", &rules));
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let rules =
            parse_policy("# header\n\nUser-agent: *  # everyone\nDisallow: /admin # nope\n");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "/admin");
    }

    #[test]
    fn the_most_specific_rule_wins() {
        let rules = parse_policy("User-agent: *\nDisallow: /a\nAllow: /a/b\n");
        assert!(!allowed("/a", &rules), "the broader Disallow covers /a");
        assert!(allowed("/a/b", &rules), "the longer Allow covers /a/b");
    }

    #[test]
    fn allow_wins_a_tie() {
        let rules = parse_policy("User-agent: *\nDisallow: /x\nAllow: /x\n");
        assert!(allowed("/x", &rules));
    }

    #[test]
    fn wildcards_and_end_anchors_apply() {
        let rules = parse_policy("User-agent: *\nDisallow: /*.pdf$\n");
        assert!(!allowed("/docs/manual.pdf", &rules));
        assert!(
            allowed("/docs/manual.pdf?x=1", &rules),
            "the $ anchors the end"
        );

        let rules = parse_policy("User-agent: *\nDisallow: /api/*/private\n");
        assert!(!allowed("/api/v1/private", &rules));
        assert!(allowed("/api/v1/public", &rules));
    }

    #[test]
    fn a_named_group_is_honoured_when_it_names_us() {
        let rules = parse_policy("User-agent: jsscan\nDisallow: /quiet\n");
        assert_eq!(rules.len(), 1, "the agent string is contained in ours");
    }

    #[test]
    fn rules_are_capped() {
        let mut body = String::from("User-agent: *\n");
        for index in 0..(MAX_RULES + 50) {
            body.push_str(&format!("Disallow: /p{index}\n"));
        }
        assert_eq!(parse_policy(&body).len(), MAX_RULES);
    }

    #[test]
    fn a_group_listing_several_agents_applies_if_any_of_them_is_ours() {
        // The first version of parse_policy set the active flag per user-agent line,
        // so a group naming both `*` and another bot was applied only by accident.
        let rules = parse_policy("User-agent: *\nUser-agent: otherbot\nDisallow: /mixed\n");
        assert_eq!(rules.len(), 1, "a multi-agent group must be honoured");
        assert_eq!(rules[0].pattern, "/mixed");
    }

    #[test]
    fn a_blank_line_does_not_end_a_group() {
        // Groups end on the next `user-agent` line after directives, not on whitespace.
        // Splitting on the blank line would apply the Allow but drop it from the group.
        let rules = parse_policy(
            "User-agent: *\nDisallow: /a\n\nAllow: /a/b\n\nUser-agent: otherbot\nDisallow: /z\n",
        );
        assert_eq!(rules.len(), 2, "both rules of the first group belong to us");
        assert!(!allowed("/a", &rules));
        assert!(allowed("/a/b", &rules));
    }
}
