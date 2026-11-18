//! The middle block of `corePatterns`: connection strings and provider shapes.
//!
//! Ported from `internal/secrets/secrets.go`, source lines ~469-604. These are the
//! entries the Go file keeps together because they share a theme: a credential
//! that appears inside a connection URL, a PEM block, or a provider shape whose
//! loose form somebody already got burned by.
//!
//! Not ported here: the four `password` / `db_password` entries. Their validator
//! is `validPasswordValue`, which ends in `validateNotPlaceholder` — a 30-word
//! placeholder list I have not read in full. A password detector that skips that
//! list is a false-positive machine, so they wait for the full read.
//!
//! Three shapes carry their scar in a comment: the Anthropic key requires the
//! provider's `AA` suffix (the loose form matched minified substrings), the OpenAI
//! key requires either a project prefix or the `T3BlbkFJ` marker *with* the `sk-`
//! prefix (a base64 blob in a Next.js chunk once reported as critical without it),
//! and the bare Google key is 35 characters after `AIza`, no more.

use std::sync::OnceLock;

use regex::Regex;

use crate::pattern::Pattern;
use crate::patterns::core_tail::has_pem_body;

static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();

#[allow(clippy::expect_used)]
pub fn core_mid_patterns() -> &'static [Pattern] {
    PATTERNS.get_or_init(|| {
        vec![
            plain(
                r#"(?i)vault[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?"#,
                "vault_token",
                "critical",
                "HashiCorp Vault token",
            ),
            plain(
                r#"(?i)kubernetes[_-]?service[_-]?account[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.]{20,})["']?"#,
                "k8s_sa_token",
                "critical",
                "Kubernetes service account token",
            ),
            plain(
                r#"(?i)ssh[_-]?private[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\/\+=]{100,})["']?"#,
                "ssh_private_key",
                "critical",
                "SSH private key (base64)",
            ),
            Pattern {
                regex: Regex::new(r"(?i)-----BEGIN OPENSSH PRIVATE KEY-----")
                    .expect("detector regex"),
                type_name: "ssh_private_key_pem",
                severity: "critical",
                description: "SSH private key (PEM)",
                validate: None,
                exclude_context: None,
                body_check: Some(has_pem_body),
                generic: false,
                claimless: false,
            },
            plain(
                r#"(?i)jdbc:[^"']*password=[^"']{8,}"#,
                "jdbc_password",
                "high",
                "JDBC connection string with password",
            ),
            plain(
                r"(?i)mongodb://[^:]+:([^@]{8,})@",
                "mongodb_password",
                "high",
                "MongoDB connection string with password",
            ),
            plain(
                r"(?i)redis://[^:]+:([^@]{8,})@",
                "redis_password",
                "high",
                "Redis connection string with password",
            ),
            plain(
                r"(?i)postgres(?:ql)?://[^:]+:([^@]{8,})@",
                "postgres_password",
                "high",
                "PostgreSQL connection string with password",
            ),
            plain(
                r"(?i)mysql://[^:]+:([^@]{8,})@",
                "mysql_password",
                "high",
                "MySQL connection string with password",
            ),
            // A credential-bearing database URL is a named leak class of its
            // own: wider scheme set than database_url (redis, amqp, mssql,
            // mariadb, cockroachdb) and a hard requirement that userinfo carry
            // credentials. Ordered before database_url so it wins the value
            // when both match; a URL with no '@' in its authority is left to
            // database_url or to nothing.
            {
                let mut pattern = plain(
                    r#"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql|mariadb|cockroachdb)://[^\s'"]{10,})\b"#,
                    "database_connection_string",
                    "high",
                    "Database connection string with credentials — rotate the password immediately",
                );
                pattern.validate = Some(valid_database_conn_string);
                pattern
            },
            // The whole connection URL, which the password-only detectors above
            // discard: the verifier can at least prove the host:port answers.
            plain(
                r#"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s"'<>;,)\\`]{8,}"#,
                "database_url",
                "high",
                "Database connection URL",
            ),
            // The api03/admin01 kind prefix is already distinctive; the earlier
            // {93}AA form was stricter than the provider's documented range.
            plain(
                r"sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,120}\b",
                "anthropic_api_key",
                "critical",
                "Anthropic API key",
            ),
            // Either a project prefix, or the T3BlbkFJ marker with the sk- prefix
            // on both sides. Without the prefix, any base64 blob that happened to
            // contain the marker was a critical finding.
            plain(
                r"sk-proj-[A-Za-z0-9_\-]{40,}|sk-(?:admin|svcacct)-[A-Za-z0-9_\-]{58}T3BlbkFJ[A-Za-z0-9_\-]{58}\b|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b",
                "openai_api_key",
                "critical",
                "OpenAI API key",
            ),
            plain(
                r"AIza[0-9A-Za-z_\-]{35}",
                "google_api_key",
                "high",
                "Google API key (bare)",
            ),
            plain(
                r#""type"\s*:\s*"service_account""#,
                "google_service_account",
                "critical",
                "Google service account credential",
            ),
            {
                // The impact value, not the web API key: a readable database URL is
                // what makes a Firebase project a finding.
                let mut pattern = plain(
                    r#"(https://[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app))(?:[/"'\s]|$)"#,
                    "firebase_database_url",
                    "high",
                    "Firebase Realtime Database URL",
                );
                pattern.validate = Some(valid_firebase_database_url);
                pattern
            },
            plain(
                r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}",
                "slack_webhook",
                "high",
                "Slack incoming webhook",
            ),
            // The four password entries. `valid_password_value` rejects the word
            // itself, prose (". "), and every placeholder in the list.
            with_validator(
                r#"(?i)password["']?\s*[:=]\s*["']([^"']{8,})["']"#,
                "password",
                "medium",
                "Hardcoded password",
            ),
            with_validator(
                r#"(?i)passwd["']?\s*[:=]\s*["']([^"']{8,})["']"#,
                "password",
                "medium",
                "Hardcoded password (passwd)",
            ),
            with_validator(
                r#"(?i)db[_-]?password["']?\s*[:=]\s*["']([^"']{8,})["']"#,
                "db_password",
                "high",
                "Database password",
            ),
            with_validator(
                r#"(?i)database[_-]?password["']?\s*[:=]\s*["']([^"']{8,})["']"#,
                "db_password",
                "high",
                "Database password",
            ),
        ]
    })
}

/// A Firebase RTDB host is one lowercase label under one of the two provider
/// domains. The verifier reuses this check before it builds the probe URL, so a
/// crafted value can never aim the request at another host.
pub(crate) fn valid_firebase_database_url(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    let Some(label) = host
        .strip_suffix(".firebaseio.com")
        .or_else(|| host.strip_suffix(".firebasedatabase.app"))
    else {
        return false;
    };
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Credential-free URLs are not secrets: the authority must carry userinfo
/// ('@'). The typed-password precedence check lives in the engine's post-pass,
/// next to `matches_typed_secret_shape`, for the same reason Go keeps it out of
/// the validator — it would make the pattern table depend on itself.
pub(crate) fn valid_database_conn_string(value: &str) -> bool {
    let rest = match value.find("://") {
        Some(index) => &value[index + 3..],
        None => value,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.rfind('@').is_some()
}

#[allow(clippy::expect_used)]
fn with_validator(
    regex: &str,
    type_name: &'static str,
    severity: &'static str,
    description: &'static str,
) -> Pattern {
    Pattern {
        regex: Regex::new(regex).expect("detector regex"),
        type_name,
        severity,
        description,
        validate: Some(crate::util::valid_password_value),
        exclude_context: None,
        body_check: None,
        generic: false,
        claimless: false,
    }
}

#[allow(clippy::expect_used)]
fn plain(
    regex: &str,
    type_name: &'static str,
    severity: &'static str,
    description: &'static str,
) -> Pattern {
    Pattern {
        regex: Regex::new(regex).expect("detector regex"),
        type_name,
        severity,
        description,
        validate: None,
        exclude_context: None,
        body_check: None,
        generic: false,
        claimless: false,
    }
}
