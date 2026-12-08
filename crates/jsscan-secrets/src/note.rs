//! Advisory notes and the public-by-design gate.
//!
//! Ported from `internal/secrets/note.go`. Both functions are pure and both are
//! deliberately narrow: the note explains a value that is *meant* to be shipped
//! to browsers, and the gate removes only the values that cannot authenticate a
//! principal. A Google API key can authenticate when its API restrictions are
//! open, so it keeps the note instead of being dropped.

/// A short caveat for values that are routinely shipped to browsers on purpose.
///
/// Advisory only: nothing here changes a stored severity. A credential the
/// opt-in verifier confirmed live stays critical regardless of what this says.
pub fn note_for(secret_type: &str, value: &str) -> &'static str {
    let value = value.trim();

    if value.starts_with("pk_test") {
        return "publishable/test key — confirm before treating it as a secret";
    }
    if value.starts_with("pk_live") {
        return "publishable key (live mode) — designed for the browser, not a server secret";
    }
    if secret_type == "stripe_publishable_key" || secret_type == "stripe_publishable" {
        return "publishable key — designed for the browser, not a server secret";
    }
    if value.starts_with("pk_") {
        return "publishable key — designed for the browser, not a server secret";
    }
    if value.starts_with("AIza") {
        return "Google API key — routinely shipped in client code; check its API restrictions before treating it as a secret";
    }
    ""
}

/// Whether a detected value is issued to browsers on purpose and cannot
/// authenticate anyone, with a short reason.
///
/// The sink suppresses it and counts what it dropped in a scan warning; the
/// detector still reports it, because the bench measures detection, not policy.
pub fn is_public_by_design(secret_type: &str, value: &str) -> Option<&'static str> {
    if secret_type == "stripe_publishable_key" || secret_type == "stripe_publishable_key_test" {
        return Some("publishable Stripe key");
    }
    if value.starts_with("pk_live_") || value.starts_with("pk_test_") {
        return Some("publishable Stripe key");
    }
    if value.starts_with("pk.") && value.len() > 30 && !value.contains(' ') {
        return Some("publishable Mapbox key");
    }
    if secret_type == "ga4_api_secret" {
        return Some("GA4 Measurement Protocol secret");
    }
    if value.starts_with("phc_") {
        // PostHog project API key — the write-only key shipped to browsers.
        return Some("PostHog public project key");
    }
    if secret_type == "clerk_publishable_key" && value.starts_with("pk_") {
        return Some("Clerk publishable key");
    }
    if secret_type == "sentry_dsn" {
        return Some("Sentry DSN — public by design");
    }
    if secret_type == "jwt"
        && crate::verify::jwt_claim_string(value, "role") == "anon"
        && crate::verify::jwt_claim_string(value, "iss").contains("supabase")
    {
        // The Supabase anon JWT is the public half of the project's keys; row
        // level security is what protects the data behind it.
        return Some("Supabase anon key — public by design");
    }
    // Twilio Account SID: it identifies the account but the auth token is the
    // credential. AC + 32 hex.
    if (secret_type == "twilio_account_sid"
        || (value.len() == 34 && value.starts_with("AC")))
        && value[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return Some("Twilio Account SID");
    }
    // New Relic browser key: NRBR- + 19 hex. The user key (NRAK-) is the secret.
    if value.len() == 24
        && value.starts_with("NRBR-")
        && value[5..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return Some("New Relic browser key");
    }
    // GA4 measurement id: G- + 8..10 uppercase alphanumerics.
    if value.starts_with("G-")
        && (8..=10).contains(&value[2..].len())
        && value[2..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Some("GA4 measurement id");
    }
    // Google OAuth client id: <project digits>-<client>.apps.googleusercontent.com.
    // The client *secret* is the credential.
    if let Some(head) = value.strip_suffix(".apps.googleusercontent.com") {
        if let Some((project, client)) = head.split_once('-') {
            if !project.is_empty()
                && project.chars().all(|c| c.is_ascii_digit())
                && !client.is_empty()
                && client
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Some("Google OAuth client id");
            }
        }
    }
    None
}

/// Lower a finding one tier. Low and info stay put — the classifiers that use
/// it never push a finding below low.
pub fn demote_secret_severity(severity: &str) -> String {
    match severity {
        "critical" => "high".to_string(),
        "high" => "medium".to_string(),
        "medium" => "low".to_string(),
        other => other.to_string(),
    }
}

/// Issuer fragments that mark a JWT as issued by a test or local deployment.
/// Substring match, case-insensitive, per the classifier spec.
const JWT_TEST_ISSUER_NEEDLES: [&str; 14] = [
    "localhost",
    "127.0.0.1",
    "example.com",
    "test",
    "testing",
    "dev",
    "staging",
    "local",
    "fake",
    "dummy",
    "placeholder",
    "yourapp",
    "myapp",
    "app.local",
];

fn jwt_test_issuer(iss: &str) -> bool {
    let lower = iss.to_lowercase();
    JWT_TEST_ISSUER_NEEDLES
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Apply the expiry and issuer rules to a detected JWT. Order matters: a test
/// issuer is already noise at info, so expiry is not checked behind it. An
/// expired token loses one severity tier (never below low); a token with no
/// `exp` claim from a real issuer gets a permanence note only.
pub fn classify_jwt(hit: &mut crate::engine::Hit) {
    if hit.type_name != "jwt" {
        return;
    }
    let iss = crate::verify::jwt_claim_string(&hit.value, "iss");
    if jwt_test_issuer(&iss) {
        hit.severity = "info".to_string();
        hit.description
            .push_str(&format!(" — JWT from test/local issuer: {iss}"));
        return;
    }
    match crate::verify::jwt_claim_i64(&hit.value, "exp") {
        Some(exp) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if exp < now {
                hit.severity = demote_secret_severity(&hit.severity);
                let when = jwt_unix_to_rfc3339(exp);
                hit.description
                    .push_str(&format!(" — JWT expired at {when}"));
            }
        }
        None => {
            hit.description
                .push_str(" — no expiry — permanent credential");
        }
    }
}

/// Format a unix timestamp as RFC3339 without pulling in a datetime crate:
/// civil-from-days conversion (Howard Hinnant's algorithm).
fn jwt_unix_to_rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Read the key type out of a PEM armor header. The stored value is normally
/// just the BEGIN line; a full block also parses.
fn pem_header_type(value: &str) -> String {
    let Some(start) = value.find("-----BEGIN ") else {
        return String::new();
    };
    let rest = &value[start + "-----BEGIN ".len()..];
    let end = rest.find("-----").unwrap_or(rest.len());
    rest[..end].trim().to_string()
}

/// Describe the armor type for a `private_key_pem` finding. Without the `rsa`/
/// `der` crates the RSA modulus length is not recoverable, so every type gets
/// the type-only note plus the rotation warning — the same degradation the Go
/// side takes when DER parsing fails.
pub fn note_private_key_pem(value: &str) -> String {
    let header = pem_header_type(value);
    if header.is_empty() {
        return String::new();
    }
    let kind = if header.starts_with("RSA") {
        "RSA private key"
    } else if header.starts_with("EC") {
        "EC private key"
    } else if header.starts_with("OPENSSH") {
        "OpenSSH private key"
    } else if header.starts_with("DSA") {
        "DSA private key"
    } else if header.starts_with("ENCRYPTED") {
        "encrypted private key"
    } else if header.starts_with("PGP") {
        "PGP private key"
    } else {
        "PKCS#8 private key"
    };
    format!("{kind} — exposure is critical — rotate immediately")
}
