//! The value filters the engine runs before a candidate becomes a finding.
//!
//! Ported from `internal/secrets/secrets.go`: `idStopwords`,
//! `looksLikeIdentifier`, `falsePositivePatterns`, `isFalsePositive`,
//! `publicByDesignTypes`, `configLikeURL` and `cfgFilenamePattern`.
//!
//! These are not optional polish. Without the identifier allowlist, an unnamed
//! high-entropy candidate is any long name in a bundle; without the
//! false-positive table, every React bundle ships a "secret"; without the
//! public-by-design list, a Firebase key reads as a critical finding.
//!
//! Still to port into this module: `calculateEntropy` and `commonWordSet`
//! (`containsCommonWord`), which `entropyOk` needs. They are the entropy layer,
//! and `entropyOk` is not written here because a floor check without its entropy
//! function would be a guess wearing a constant.

use std::sync::OnceLock;

use regex::Regex;

/// The word parts that make up identifier names sharing the credential keyword
/// vocabulary (`access_token`, `client_secret`, `api_key`, `refresh_token`…). A
/// digit-free value built only from these is a name.
pub const ID_STOPWORDS: &[&str] = &[
    "access",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "key",
    "apikey",
    "api",
    "client",
    "reset",
    "credential",
    "credentials",
    "auth",
    "authorization",
    "bearer",
    "jwt",
    "session",
    "refresh",
    "public",
    "private",
    "sign",
    "signing",
    "app",
    "application",
    "service",
    "server",
    "user",
    "username",
    "account",
    "oauth",
    "webhook",
    "url",
    "endpoint",
    "config",
    "configuration",
    "value",
    "default",
    "data",
    "string",
    "number",
    "object",
    "function",
    "undefined",
    "null",
    "true",
    "false",
    "enabled",
    "disabled",
    "primary",
    "secondary",
    "internal",
    "external",
    "cloud",
    "storage",
    "database",
    "db",
    "host",
    "name",
    "type",
    "mode",
    "env",
    "environment",
    "version",
    "path",
    "file",
    "resource",
    "request",
    "response",
    "header",
    "body",
    "query",
    "param",
    "parameter",
    "field",
    "payload",
    "event",
    "message",
    "email",
    "phone",
    "address",
    "country",
    "state",
    "city",
    "code",
    "grant",
    "scope",
    "role",
    "permission",
    "group",
    "team",
    "org",
    "organization",
    "project",
    "workspace",
    "tenant",
    "domain",
    "region",
    "zone",
    "cluster",
    "node",
    "instance",
    "bucket",
    "container",
    "repository",
    "repo",
    "branch",
    "commit",
    "build",
    "deploy",
    "release",
    "pipeline",
    "workflow",
    "job",
    "task",
    "log",
    "metric",
    "trace",
    "status",
    "info",
    "debug",
    "error",
    "warning",
    "critical",
    "high",
    "medium",
    "low",
    // Design-token vocabulary that shares the credential keywords.
    "theme",
    "dark",
    "light",
    "bottom",
    "top",
    "left",
    "right",
    "center",
    "small",
    "large",
    "button",
    "input",
    "text",
    "color",
    "background",
    "border",
    "margin",
    "padding",
    "font",
    "size",
    "weight",
    "style",
    "layout",
    "grid",
    "row",
    "column",
    "icon",
    "image",
    "logo",
];

/// Known-fake placeholder values that appear in codebases as examples,
/// documentation inline, or test fixtures. A string matching one verbatim
/// (after trimming and lowercasing) is never reported, regardless of entropy.
/// Ported from `valueStopwords` in `internal/secrets/secrets.go`; every key is
/// lowercase because the lookup lowercases the value first.
pub const VALUE_STOPWORDS: &[&str] = &[
    "0123456789abcdef0123456789abcdef",
    "1234567890abcdef1234567890abcdef",
    "abcdef0123456789abcdef0123456789",
    "0000000000000000000000000000000000000000",
    "1111111111111111111111111111111111111111",
    "ffffffffffffffffffffffffffffffffffffffff",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "********************************",
    "your-secret-key-here",
    "your_secret_key_here",
    "your-api-key-here",
    "your_api_key_here",
    "insert-your-api-key-here",
    "insert_your_api_key_here",
    "replace-with-your-key",
    "replace_with_your_key",
    "replace-me-with-your-key",
    "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "github_pat_xxxxxxxxxxxxxxxxxxxx",
    "akiaiosfodnn7example",
    "akiaiosfodnn7examplf",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
    "u0vdukvux0tfwv9irvjfx1jfuexbq0vftuu",
    "u0vdukvux0tfwv9irvjfx1jfuexbq0vfvehjuw",
    "qujdrevgr0hjsktmtu5puffsu1rvvldywvo",
    "ywjjzgvmz2hpamtsbw5vchfyc3r1dnd4exo",
    "c2vjcmv0x2tlev9ozxjlx3bszwfzzv9yzxbsywnl",
    "c2vjcmv0a2v5agvyzxbszwfzzxjlcgxhy2u",
    "cgfzc3dvcmqxmjm0nty3odkwywjjzgvmz2hpamts",
    "bxlwyxnzd29yzdeymzq1njc4otbhymnkzwy",
    "mtizndu2nzg5mdeymzq1njc4otaxmjm0nty3odkw",
    "zxlkagjhy2lpaupjvxpjmu5psxnjbli",
    "eyjhbgcioijiuzi1niisinr5cci6ikpxvcj9",
    "mock_key_for_testing_purposes_only",
    "fake_api_key_for_example_purposes",
    "example_api_key_not_a_real_key",
    "this_is_a_fake_key_for_testing",
    "dummy_secret_key_not_real",
    "test_secret_key_do_not_use",
    "placeholder_api_key_value",
    "sample_secret_for_documentation",
    "redacted_for_security_reasons",
    "removed_for_security_reasons",
    "your-access-token-here",
    "your_refresh_token_here",
    "your-client-secret-here",
    "your-app-secret-here",
    "your-webhook-secret-here",
    "your-signing-secret-here",
    "your-private-key-here",
    "your-encryption-key-here",
    "changeme1234567890abcdef",
    "password1234567890abcdef",
    "letmein1234567890abcdef",
    "admin1234567890abcdef",
    "qwerty1234567890abcdef",
    "asdfgh1234567890abcdef",
    "zxcvbn1234567890abcdef",
    "0123456789abcdef",
    "abcdef0123456789",
    "fedcba9876543210",
    "0123456789abcdefabcdef",
    "0123456789abcdef01234567",
    "deadbeefdeadbeefdeadbeefdeadbeef",
    "cafebabecafebabecafebabecafebabe",
    "feedfacefeedfacefeedfacefeedface",
    "8badf00d8badf00d8badf00d8badf00d",
    "badc0ffee0ddf00dbadc0ffee0ddf00d",
    "deadc0dedeadc0dedeadc0dedeadc0de",
    "abcdefabcdefabcdefabcdefabcdefab",
    "12341234123412341234123412341234",
    "11112222333344445555666677778888",
    "aaaa1111bbbb2222cccc3333dddd4444",
    "aaaabbbbccccddddeeeeffffgggghhhh",
    "abcd1234abcd1234abcd1234abcd1234",
    "key_key_key_key_key_key_key_key",
    "secret_secret_secret_secret_secret",
    "token_token_token_token_token_token",
    "api_key_api_key_api_key_api_key",
    "password_password_password_password",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "00000000000000000000000000000000",
    "11111111111111111111111111111111",
    "99999999999999999999999999999999",
];

/// Whether a value is a known placeholder, verbatim after trim + lowercase.
pub fn is_value_stopword(value: &str) -> bool {
    let normalized = value.trim().to_lowercase();
    VALUE_STOPWORDS.contains(&normalized.as_str())
}

/// The id-not-secret allowlist: a digit-free name, either camelCase,
/// hyphen/underscore shaped, or a compound made only of the credential keyword
/// vocabulary.
pub fn looks_like_identifier(value: &str) -> bool {
    if value.bytes().any(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes
        .windows(2)
        .any(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase())
    {
        return true;
    }
    let lower = value.to_lowercase();
    let parts: Vec<&str> = lower
        .split(['_', '-'])
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return false;
    }
    parts.iter().all(|part| ID_STOPWORDS.contains(part))
}

/// Shapes that fill a minified bundle and are not credentials.
#[allow(clippy::expect_used)]
pub fn false_positive_patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            // CSS data URIs: data:image/...;base64,...
            Regex::new(
                r"data:image/(?:png|jpeg|jpg|gif|webp|svg\+xml);base64,[a-zA-Z0-9+/=]{100,}",
            )
            .expect("false positive regex"),
            // SVG path data: M10 10 L20 20 C30 30 …
            Regex::new(r"(?:^|\s)[MmLlHhVvCcSsQqTtAaZz]\s*[\d\.\-\s,]{50,}")
                .expect("false positive regex"),
            // Source map mappings: AAAA,AAAA,AAAA,…
            Regex::new(r"^[A-Za-z0-9+/=]{4,}(?:,[A-Za-z0-9+/=]{4,}){10,}$")
                .expect("false positive regex"),
            // Minified assignments like a=verylongstring.
            Regex::new(r"^[a-zA-Z0-9]{2,}=[a-zA-Z0-9]{50,}$").expect("false positive regex"),
            // The React PropTypes internal constant, which every React bundle
            // ships. Matched value-only, so a real secret beside it survives.
            Regex::new(r"^SECRET_DO_NOT_PASS(?:_THIS_OR_YOU_WILL_BE_FIRED)?$")
                .expect("false positive regex"),
            // Subresource-integrity hashes: "sha256-<base64>" is a digest of a
            // public asset, never a credential.
            Regex::new(r"(?i)^sha(?:256|384|512)-[A-Za-z0-9+/=]+$").expect("false positive regex"),
            // Excel/Office binary record names (BrtBeginA, BrtRowHdr, …).
            Regex::new(r"^Brt[A-Z][A-Za-z0-9]*$").expect("false positive regex"),
        ]
    })
}

#[allow(clippy::expect_used)]
fn uuid_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("uuid regex")
    })
}

/// Matched against the value only, never the surrounding line, so an unrelated
/// token on the same line cannot suppress a real secret.
///
/// `allow_uuid` exists because a UUID is context dependent: next to `apiKey` it is
/// a real key shape (Segment, PostHog, Algolia); bare, it is a correlation id.
pub fn is_false_positive(value: &str, allow_uuid: bool) -> bool {
    false_positive_patterns()
        .iter()
        .any(|pattern| pattern.is_match(value))
        || (!allow_uuid && uuid_value(value))
}

/// Whether the whole value is a UUID — the shape instrument keys and config
/// blobs take near credential keywords.
pub(crate) fn uuid_value(value: &str) -> bool {
    uuid_pattern().is_match(value)
}

/// Keys issued to browsers on purpose. Format matching cannot tell them from a
/// stolen secret, so they stay in the findings but cap low with a note.
pub fn public_by_design_type(secret_type: &str) -> bool {
    matches!(
        secret_type,
        "google_api_key"
            | "google_maps_api_key"
            | "firebase_api_key"
            | "youtube_api_key"
            | "sentry_dsn"
    )
}

#[allow(clippy::expect_used)]
fn config_filename_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)(config|env|settings|cred|token|secret|private|backup)")
            .expect("config filename regex")
    })
}

/// The SecretHunter filename tier: judge a body by the name it was served under.
/// A `.env` or `config.json` deserves a lower entropy floor; an app chunk named
/// `config-[hash].js` stays out, because the hash breaks the match.
pub fn config_like_url(source_url: &str) -> bool {
    let mut path = source_url;
    if let Some(index) = path.find(['?', '#']) {
        path = &path[..index];
    }
    if let Some(index) = path.rfind('/') {
        path = &path[index + 1..];
    }
    config_filename_pattern().is_match(path)
}
