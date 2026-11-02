//! Observed value kinds and exemplar buckets.
//!
//! Ported from `internal/crawl/observed.go`. The crawl witnesses real identifier values
//! in the URLs it fetches; the verifier prefers those over static defaults, because a
//! value the target's own URLs use is one its routes actually accept.
//!
//! **Order of classification is the whole point.** An epoch timestamp is ten digits and
//! a SHA-256 digest is a 24+ alphanumeric run, so a careless order buckets them as
//! `int` and `token` — and an IDOR probe that substitutes a token where a hex digest
//! belonged gets a 404, which reads as "not an IDOR" when it is really "wrong shape".
//! Date and hash are therefore checked before int and token, and that order was
//! measured over 178,387 real values.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

pub const KIND_INT: &str = "int";
pub const KIND_UUID: &str = "uuid";
pub const KIND_SLUG: &str = "slug";
pub const KIND_EMAIL: &str = "email";
pub const KIND_TOKEN: &str = "token";
pub const KIND_HASH: &str = "hash";
pub const KIND_DATE: &str = "date";

/// How many exemplars a kind keeps. Ample for hydration and nothing else.
const MAX_EXEMPLARS: usize = 32;

#[allow(clippy::expect_used)]
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("observed regex")
}

fn int_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^\d{1,10}$"))
}

fn uuid_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        re(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    })
}

fn email_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$"))
}

fn token_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^[A-Za-z0-9_-]{24,}$"))
}

fn slug_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^[a-z0-9](?:[a-z0-9_-]{2,40})$"))
}

fn hash_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$"))
}

fn date_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| re(r"^(?:1[0-9]{9}|1[0-9]{12})$"))
}

/// Safe fallbacks for a kind the scan saw nothing of. The UUID is version-4 shaped so
/// it cannot collide with a real bucket of user data.
pub fn default_value(kind: &str) -> &'static str {
    match kind {
        KIND_INT => "1",
        KIND_UUID => "00000000-0000-4000-8000-000000000000",
        KIND_SLUG => "example",
        KIND_EMAIL => "probe@example.com",
        KIND_TOKEN | KIND_HASH => "0123456789abcdef0123456789abcdef",
        KIND_DATE => "1700000000",
        _ => "",
    }
}

/// Map a raw URL value onto a normalised kind, or `""` when nothing stands in for it.
pub fn classify_value(value: &str) -> &'static str {
    // Date and hash first: an epoch is digits and a digest is an alphanumeric run.
    if date_re().is_match(value) {
        return KIND_DATE;
    }
    if hash_re().is_match(value) {
        return KIND_HASH;
    }
    if int_re().is_match(value) {
        return KIND_INT;
    }
    if uuid_re().is_match(value) {
        return KIND_UUID;
    }
    if email_re().is_match(value) {
        return KIND_EMAIL;
    }
    if token_re().is_match(value) {
        return KIND_TOKEN;
    }
    if slug_re().is_match(value) {
        return KIND_SLUG;
    }
    ""
}

/// The exemplar set one scan witnessed.
#[derive(Debug, Default, Clone)]
pub struct ObservedValues {
    by_kind: HashMap<&'static str, Vec<String>>,
}

impl ObservedValues {
    pub fn new() -> Self {
        Self::default()
    }

    /// Walk crawled URLs — path segments and query values — and bucket what classifies.
    pub fn collect<'a>(urls: impl IntoIterator<Item = &'a str>) -> Self {
        let mut observed = Self::new();
        for raw in urls {
            let Ok(url) = Url::parse(raw) else {
                continue;
            };
            for segment in url.path().split('/') {
                observed.add(classify_value(segment), segment);
            }
            for (_, value) in url.query_pairs() {
                observed.add(classify_value(&value), &value);
            }
        }
        observed
    }

    fn add(&mut self, kind: &'static str, value: &str) {
        if kind.is_empty() || value.is_empty() {
            return;
        }
        let list = self.by_kind.entry(kind).or_default();
        if list.iter().any(|existing| existing == value) {
            return;
        }
        if list.len() < MAX_EXEMPLARS {
            list.push(value.to_string());
        }
    }

    /// The first exemplar of a kind, which is what hydration prefers.
    pub fn get(&self, kind: &str) -> Option<&str> {
        self.by_kind
            .get(kind)
            .and_then(|list| list.first())
            .map(String::as_str)
    }

    /// An exemplar of `kind` other than `not` — the second value an IDOR confirmation
    /// substitutes.
    pub fn alternative(&self, kind: &str, not: &str) -> Option<&str> {
        self.by_kind
            .get(kind)
            .and_then(|list| list.iter().find(|value| value.as_str() != not))
            .map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.by_kind.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The value kind a placeholder name implies. Unknown names fall back to slug.
pub fn kind_from_placeholder_name(name: &str) -> &'static str {
    let name = name.to_lowercase();
    let has = |needle: &str| name.contains(needle);

    if has("uuid") || has("guid") || uuid_re().is_match(&name) {
        return KIND_UUID;
    }
    if has("hash") || has("sha") || has("md5") || has("digest") {
        return KIND_HASH;
    }
    if name == "date"
        || name == "time"
        || name == "timestamp"
        || name == "ts"
        || name.ends_with("_date")
        || name.ends_with("_time")
        || name.ends_with("_ts")
        || (name.ends_with("at") && (has("creat") || has("updat") || has("expir")))
    {
        return KIND_DATE;
    }
    if has("email") || has("mail") {
        return KIND_EMAIL;
    }
    if has("token") || has("key") || has("secret") {
        return KIND_TOKEN;
    }
    if has("id") || has("num") || has("count") || has("page") || has("limit") || has("size") {
        return KIND_INT;
    }
    KIND_SLUG
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_hashes_win_over_int_and_token() {
        // The whole reason date and hash are checked first.
        assert_eq!(classify_value("1700000000"), KIND_DATE);
        assert_eq!(
            classify_value("0123456789abcdef0123456789abcdef"),
            KIND_HASH
        );
        assert_eq!(
            classify_value("0123456789abcdef0123456789abcdef01234567"),
            KIND_HASH
        );
        assert_eq!(classify_value("42"), KIND_INT);
    }

    #[test]
    fn the_ordinary_kinds_classify() {
        assert_eq!(
            classify_value("3f1a9c72-5b8e-4d06-9a12-7c4e8b05a1c3"),
            KIND_UUID
        );
        assert_eq!(classify_value("someone@example.test"), KIND_EMAIL);
        assert_eq!(
            classify_value("abcdefghijklmnopqrstuvwxyz012345"),
            KIND_TOKEN
        );
        assert_eq!(classify_value("bottom-left"), KIND_SLUG);
        assert_eq!(classify_value("!!!"), "");
    }

    #[test]
    fn collection_buckets_path_segments_and_query_values() {
        let observed = ObservedValues::collect([
            "https://a.test/users/42/profile?page=7&q=bottom-left",
            "https://a.test/orders/43",
        ]);
        assert_eq!(observed.get(KIND_INT), Some("42"));
        assert_eq!(
            observed.alternative(KIND_INT, "42"),
            Some("7"),
            "page=7 is another int"
        );
        assert_eq!(
            observed.get(KIND_SLUG),
            Some("users"),
            "the first slug in URL order wins"
        );
    }

    #[test]
    fn an_alternative_is_a_different_value_of_the_same_kind() {
        let observed = ObservedValues::collect(["https://a.test/x/42/y/43"]);
        assert_eq!(observed.get(KIND_INT), Some("42"));
        assert_eq!(observed.alternative(KIND_INT, "42"), Some("43"));
    }

    #[test]
    fn a_placeholder_name_picks_the_kind_the_substitution_needs() {
        assert_eq!(kind_from_placeholder_name("userId"), KIND_INT);
        assert_eq!(kind_from_placeholder_name("page"), KIND_INT);
        assert_eq!(kind_from_placeholder_name("guid"), KIND_UUID);
        assert_eq!(kind_from_placeholder_name("sha256"), KIND_HASH);
        assert_eq!(kind_from_placeholder_name("created_at"), KIND_DATE);
        assert_eq!(kind_from_placeholder_name("email"), KIND_EMAIL);
        assert_eq!(kind_from_placeholder_name("apiKey"), KIND_TOKEN);
        assert_eq!(kind_from_placeholder_name("slug"), KIND_SLUG);
    }

    #[test]
    fn defaults_keep_their_shape() {
        assert_eq!(default_value(KIND_INT), "1");
        assert!(
            default_value(KIND_UUID).contains("-4000-"),
            "version-4 shaped"
        );
        assert_eq!(default_value(""), "");
    }
}
