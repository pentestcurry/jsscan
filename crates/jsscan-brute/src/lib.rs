//! Subdomain permutations for the DNS bruteforce source.
//!
//! Ported from `internal/brute/permutation.go`. Two generators with different jobs: the
//! permutator takes a name that already resolves and guesses variants around it, and the
//! wordlist permutator builds candidates from words under a domain. Both dedupe and both
//! refuse to emit a name that is not a valid hostname — a synthesised candidate that
//! cannot exist wastes a lookup and looks like a finding to whoever reads the log.
//!
//! **Not ported here:** `DNSBruteforceSource.Collect`. It needs the resolver client
//! (`internal/dns`), which the Rust tree does not have yet — `jsscan-net` carries the wire
//! codec, not a `Resolver` trait. The source lands with the enum wave, where the DNS
//! client does, rather than shipping a collector that cannot resolve anything.

use std::collections::HashSet;
use std::path::Path;

use anyhow::Result;

const SEPARATORS: [&str; 4] = ["-", "", ".", "_"];

const PREFIXES: [&str; 33] = [
    "", "dev", "staging", "test", "prod", "api", "admin", "app", "web", "mail", "vpn", "git", "ci",
    "cdn", "static", "assets", "media", "img", "images", "js", "css", "api-v1", "api-v2", "v1",
    "v2", "beta", "alpha", "demo", "sandbox", "preprod", "uat", "qa", "stage",
];

const SUFFIXES: [&str; 31] = [
    "", "dev", "staging", "test", "prod", "api", "admin", "app", "web", "mail", "vpn", "git", "ci",
    "cdn", "backup", "bak", "old", "new", "tmp", "temp", "dev1", "dev2", "test1", "test2", "prod1",
    "prod2", "01", "02", "1", "2", "3",
];

/// Lowercase letter to the digit that replaces it.
fn leet(character: char) -> Option<char> {
    Some(match character {
        'a' | 'A' => '4',
        'e' | 'E' => '3',
        'i' | 'I' => '1',
        'o' | 'O' => '0',
        's' | 'S' => '5',
        't' | 'T' => '7',
        'g' | 'G' => '9',
        'b' | 'B' => '8',
        _ => return None,
    })
}

/// Guesses variants around a name that already resolves.
#[derive(Debug, Clone, Default)]
pub struct Permutator;

impl Permutator {
    pub fn new() -> Self {
        Self
    }

    /// Every valid, unique candidate for `base`, the original name first.
    pub fn generate(&self, base: &str) -> Vec<String> {
        let base = base.trim().to_lowercase();
        if base.is_empty() {
            return Vec::new();
        }
        let Some((subdomain, domain)) = base.split_once('.') else {
            return Vec::new();
        };
        if subdomain.is_empty() || domain.is_empty() {
            return Vec::new();
        }

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let add = |candidate: String, seen: &mut HashSet<String>, out: &mut Vec<String>| {
            if seen.contains(&candidate) {
                return;
            }
            if !is_valid_hostname(&candidate) {
                return;
            }
            seen.insert(candidate.clone());
            out.push(candidate);
        };

        add(format!("{subdomain}.{domain}"), &mut seen, &mut out);

        for separator in SEPARATORS {
            for prefix in PREFIXES.iter().filter(|prefix| !prefix.is_empty()) {
                add(
                    format!("{prefix}{separator}{subdomain}.{domain}"),
                    &mut seen,
                    &mut out,
                );
            }
            for suffix in SUFFIXES.iter().filter(|suffix| !suffix.is_empty()) {
                add(
                    format!("{subdomain}{separator}{suffix}.{domain}"),
                    &mut seen,
                    &mut out,
                );
            }
            for prefix in PREFIXES {
                for suffix in SUFFIXES {
                    if prefix.is_empty() && suffix.is_empty() {
                        continue;
                    }
                    add(
                        format!("{prefix}{separator}{subdomain}{separator}{suffix}.{domain}"),
                        &mut seen,
                        &mut out,
                    );
                }
            }
        }

        let leet_form = self.leet_transform(subdomain);
        if leet_form != subdomain {
            add(format!("{leet_form}.{domain}"), &mut seen, &mut out);
            for separator in SEPARATORS {
                for prefix in PREFIXES.iter().filter(|prefix| !prefix.is_empty()) {
                    add(
                        format!("{prefix}{separator}{leet_form}.{domain}"),
                        &mut seen,
                        &mut out,
                    );
                }
                for suffix in SUFFIXES.iter().filter(|suffix| !suffix.is_empty()) {
                    add(
                        format!("{leet_form}{separator}{suffix}.{domain}"),
                        &mut seen,
                        &mut out,
                    );
                }
            }
        }

        for prefix in PREFIXES.iter().filter(|prefix| !prefix.is_empty()) {
            add(format!("{prefix}.{domain}"), &mut seen, &mut out);
        }

        out
    }

    /// Replace the letters that have an obvious digit twin.
    pub fn leet_transform(&self, text: &str) -> String {
        text.chars()
            .map(|character| leet(character).unwrap_or(character))
            .collect()
    }
}

/// Builds candidates from words under a domain.
#[derive(Debug, Clone)]
pub struct WordlistPermutator {
    words: Vec<String>,
}

impl WordlistPermutator {
    /// Trim, lowercase and dedupe; a word with whitespace inside is not a label.
    pub fn new(words: &[String]) -> Self {
        let mut seen = HashSet::new();
        let mut unique = Vec::new();
        for word in words {
            let word = word.trim().to_lowercase();
            if word.is_empty() || word.chars().any(char::is_whitespace) {
                continue;
            }
            if seen.insert(word.clone()) {
                unique.push(word);
            }
        }
        Self { words: unique }
    }

    /// Single-label names first, then two-word combinations capped at `max_comb`
    /// (`0` means no cap).
    pub fn combine(&self, base_domain: &str, max_comb: usize) -> Vec<String> {
        let base_domain = base_domain.trim().to_lowercase();
        if base_domain.is_empty() || !base_domain.contains('.') {
            return Vec::new();
        }

        let mut seen = HashSet::new();
        let mut out = Vec::new();

        for word in &self.words {
            let candidate = format!("{word}.{base_domain}");
            if is_valid_hostname(&candidate) {
                seen.insert(candidate.clone());
                out.push(candidate);
                if max_comb > 0 && out.len() >= max_comb {
                    return out;
                }
            }
        }

        for (index, first) in self.words.iter().enumerate() {
            for second in &self.words {
                if max_comb > 0 && out.len() >= max_comb {
                    return out;
                }
                for separator in ["-", "", "_"] {
                    let candidate = format!("{first}{separator}{second}.{base_domain}");
                    if is_valid_hostname(&candidate) && seen.insert(candidate.clone()) {
                        out.push(candidate);
                    }
                }
            }
            // Go stops the outer loop after the first hundred words: the pair space is
            // quadratic and the useful names are near the front of a curated list.
            if index > 100 {
                break;
            }
        }

        out
    }
}

/// Read a wordlist: one entry per line, blank lines and `#` comments skipped.
pub fn load_wordlist(path: impl AsRef<Path>) -> Result<Vec<String>> {
    let data = std::fs::read_to_string(path)?;
    Ok(data
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect())
}

/// The built-in list, verbatim from Go (including its duplicates — it is a candidate
/// pool, not a set).
pub fn default_wordlist() -> Vec<String> {
    const WORDS: &str = "www mail ftp localhost webmail smtp pop ns1 ns2 ns3 ns4 dns1 dns2 dns3 dns4 mx1 mx2 mx3 vpn remote ssh git svn hg cvs cpanel whm plesk webdisk autodiscover autoconfig m mobile api api-v1 api-v2 v1 v2 v3 graphql rest dev development staging stage test testing qa prod production live app application admin administrator dashboard panel control manage management portal secure security ssl tls vpn ssh sftp ftps cdn static assets media images img js css fonts font download uploads files file docs doc help support kb knowledge wiki blog news press shop store cart checkout payment pay billing account accounts user users profile profiles login signin signup register auth oauth sso ldap ad activedirectory radius kerberos monitor monitoring metrics grafana prometheus kibana log logs logging elasticsearch logstash fluentd jenkins ci cd build deploy deployment pipeline gitlab github bitbucket gitea gogs svn hg jira confluence redmine trac bugzilla db database sql mysql postgres postgresql mongo redis memcached rabbitmq kafka mq queue docker k8s kubernetes swarm mesos nomad registry harbor nexus artifactory npm pypi backup backups bak old archive archives temp tmp test1 test2 dev1 dev2 stage1 stage2 internal intranet corp corporate office hq partner partners vendor vendors client clients customer customers demo sandbox playground try status health ping uptime down maintenance mail email smtp imap pop3 pop webmail roundcube calendar cal contacts addressbook drive files cloud storage backup sync share nextcloud owncloud wiki docs documentation readme changelog releases security vuln vulnerability pentest bugbounty hackerone beta alpha gamma delta rc release canary edge nightly latest stable lts current previous";
    WORDS.split(' ').map(str::to_string).collect()
}

/// A hostname a lookup could actually ask for.
///
/// Go deliberately allows leading and trailing hyphens inside a label and allows `_`; a
/// stricter rule would silently drop candidates the target may still answer for.
pub fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let Some(dot) = host.rfind('.') else {
        return false;
    };
    let tld = &host[dot + 1..];
    if tld.len() < 2 || !tld.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return false;
    }

    let mut label_len = 0;
    for byte in host.bytes() {
        if byte != b'.' {
            let ok = byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
            if !ok {
                return false;
            }
            label_len += 1;
            continue;
        }
        if label_len == 0 || label_len > 63 {
            return false;
        }
        label_len = 0;
    }
    label_len != 0 && label_len <= 63
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_original_name_is_first_and_only_once() {
        let names = Permutator::new().generate("example.com");
        assert!(!names.is_empty());
        assert_eq!(names[0], "example.com");
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len(), "candidates are deduped");
    }

    #[test]
    fn leet_replaces_the_obvious_letters() {
        let permutator = Permutator::new();
        for (input, expected) in [
            ("admin", "4dm1n"),
            ("test", "7357"),
            ("password", "p455w0rd"),
            ("leet", "l337"),
            ("example", "3x4mpl3"),
        ] {
            assert_eq!(permutator.leet_transform(input), expected, "{input}");
        }
    }

    #[test]
    fn hostname_validity_matches_go() {
        for valid in [
            "example.com",
            "www.example.com",
            "a.b.example.com",
            "test123.example.com",
            "a-b.example.com",
        ] {
            assert!(is_valid_hostname(valid), "{valid}");
        }
        for invalid in [
            "",
            "example..com",
            ".example.com",
            "example.com.",
            "exa mple.com",
        ] {
            assert!(!is_valid_hostname(invalid), "{invalid}");
        }
    }

    #[test]
    fn wordlist_words_combine_under_the_domain() {
        let words = ["test", "dev", "staging"].map(str::to_string).to_vec();
        let names = WordlistPermutator::new(&words).combine("example.com", 0);
        assert!(names.contains(&"test.example.com".to_string()));
        assert!(names.contains(&"test-dev.example.com".to_string()));
    }

    #[test]
    fn the_default_wordlist_keeps_its_common_entries() {
        let words = default_wordlist();
        assert!(!words.is_empty());
        for expected in ["www", "mail", "ftp", "api", "dev", "staging", "test"] {
            assert!(words.iter().any(|word| word == expected), "{expected}");
        }
    }
}
